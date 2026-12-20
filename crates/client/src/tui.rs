//! Terminal screens: drawing and key handling.

use crate::account::{AccountKey, Identity};
use crate::app::{CallState, Chat, LineKind, Status, MAX_MESSAGE_CHARS};
use crate::voice::audio::Recorder;
use crate::voice::codec::{encode_clip, MAX_CLIP_MS};
use crate::voice::mask::{Mask, VoiceMask};
use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap,
};
use ratatui::Frame;
use std::sync::Arc;
use std::time::Instant;
use zeroize::Zeroizing;

const ACCENT: Color = Color::Rgb(167, 139, 250);
const ACCENT_2: Color = Color::Rgb(224, 128, 214);
const MUTED: Color = Color::Rgb(128, 128, 150);
const DANGER: Color = Color::Rgb(248, 113, 113);
const OK: Color = Color::Rgb(74, 222, 128);
const SELECTED: Color = Color::Rgb(45, 40, 70);

pub enum Screen {
    Welcome {
        selected: usize,
    },
    NewKey {
        key: AccountKey,
        typed: Zeroizing<String>,
        error: Option<String>,
    },
    Login {
        input: Zeroizing<String>,
        error: Option<String>,
    },
    Unlock {
        identity: Arc<Identity>,
        input: Zeroizing<String>,
        error: Option<String>,
    },
    Chat(Box<Chat>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PromptKind {
    Passphrase,
    Decoy,
}

pub struct Prompt {
    kind: PromptKind,
    input: Zeroizing<String>,
    first: Option<Zeroizing<String>>,
    error: Option<String>,
}

pub struct Ui {
    pub screen: Screen,
    pub input: String,
    pub scroll: usize,
    pub relay: String,
    pub recording: Option<(Recorder, Instant)>,
    pub prompt: Option<Prompt>,
}

pub enum Action {
    None,
    Quit,
    Login(AccountKey),
    Unlock(Arc<Identity>, Zeroizing<String>),
    Panic,
}

impl Ui {
    pub fn new(relay: String) -> Self {
        Self {
            screen: Screen::Welcome { selected: 0 },
            input: String::new(),
            scroll: 0,
            relay,
            recording: None,
            prompt: None,
        }
    }

    pub fn toggle_recording(&mut self) {
        let Screen::Chat(chat) = &mut self.screen else {
            return;
        };
        match self.recording.take() {
            None => match Recorder::start() {
                Ok(r) => self.recording = Some((r, Instant::now())),
                Err(e) => chat.notice = Some(format!("Can't record: {e}")),
            },
            Some((recorder, _)) => {
                let mut samples = recorder.stop();
                Mask::new(chat.voice_mask).process(&mut samples);
                match encode_clip(&samples) {
                    Ok((clip, millis)) if millis >= 200 => chat.submit_voice(clip, millis),
                    Ok(_) => chat.notice = Some("Too short to send.".into()),
                    Err(e) => chat.notice = Some(format!("Couldn't encode the recording: {e}")),
                }
            }
        }
    }

    /// Forgets everything: the open account, its messages, any recording or half-typed text.
    pub fn lock(&mut self) {
        self.recording = None;
        self.prompt = None;
        self.input.clear();
        self.scroll = 0;
        self.screen = Screen::Welcome { selected: 0 };
    }

    /// Sends the recording when it reaches the length limit.
    pub fn tick(&mut self) {
        if self
            .recording
            .as_ref()
            .is_some_and(|(_, started)| started.elapsed().as_millis() as u32 >= MAX_CLIP_MS)
        {
            self.toggle_recording();
        }
    }

    pub fn handle(&mut self, event: Event) -> Action {
        match event {
            Event::Key(key) if key.kind != KeyEventKind::Release => self.key(key),
            Event::Paste(text) => {
                self.paste(&text);
                Action::None
            }
            _ => Action::None,
        }
    }

    fn paste(&mut self, text: &str) {
        let clean: String = text.chars().filter(|c| !c.is_control()).collect();
        match &mut self.screen {
            Screen::Login { input, .. } | Screen::Unlock { input, .. } => input.push_str(&clean),
            Screen::Chat(_) if self.prompt.is_some() => {
                if let Some(p) = &mut self.prompt {
                    p.input.push_str(&clean);
                }
            }
            Screen::NewKey { typed, .. } => typed.push_str(&clean),
            Screen::Chat(_) => {
                let room = MAX_MESSAGE_CHARS.saturating_sub(self.input.chars().count());
                self.input.extend(clean.chars().take(room));
            }
            Screen::Welcome { .. } => {}
        }
    }

    fn key(&mut self, key: KeyEvent) -> Action {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Action::Quit;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('x') {
            return Action::Panic;
        }
        match &mut self.screen {
            Screen::Welcome { selected } => match key.code {
                KeyCode::Up | KeyCode::Char('k') => *selected = selected.saturating_sub(1),
                KeyCode::Down | KeyCode::Char('j') => *selected = (*selected + 1).min(2),
                KeyCode::Esc | KeyCode::Char('q') => return Action::Quit,
                KeyCode::Enter => match selected {
                    0 => {
                        self.screen = Screen::NewKey {
                            key: AccountKey::generate(),
                            typed: Zeroizing::new(String::new()),
                            error: None,
                        }
                    }
                    1 => {
                        self.screen = Screen::Login {
                            input: Zeroizing::new(String::new()),
                            error: None,
                        }
                    }
                    _ => return Action::Quit,
                },
                _ => {}
            },
            Screen::NewKey {
                key: account,
                typed,
                error,
            } => match key.code {
                KeyCode::Esc => self.screen = Screen::Welcome { selected: 0 },
                KeyCode::Backspace => {
                    typed.pop();
                }
                KeyCode::Char(c) => typed.push(c),
                KeyCode::Enter => {
                    let shown = account.display();
                    let last = shown.rsplit('-').next().unwrap_or_default().to_string();
                    if typed.trim().eq_ignore_ascii_case(&last) {
                        let Screen::NewKey { key, .. } =
                            std::mem::replace(&mut self.screen, Screen::Welcome { selected: 0 })
                        else {
                            unreachable!()
                        };
                        return Action::Login(key);
                    }
                    *error = Some("That doesn't match the last group of your key.".into());
                }
                _ => {}
            },
            Screen::Login { input, error } => match key.code {
                KeyCode::Esc => self.screen = Screen::Welcome { selected: 1 },
                KeyCode::Backspace => {
                    input.pop();
                }
                KeyCode::Char(c) => input.push(c),
                KeyCode::Enter => match AccountKey::parse(input) {
                    Ok(key) => return Action::Login(key),
                    Err(e) => *error = Some(e.to_string()),
                },
                _ => {}
            },
            Screen::Unlock {
                identity, input, ..
            } => match key.code {
                KeyCode::Esc => self.screen = Screen::Welcome { selected: 1 },
                KeyCode::Backspace => {
                    input.pop();
                }
                KeyCode::Char(c) => input.push(c),
                KeyCode::Enter => {
                    return Action::Unlock(identity.clone(), std::mem::take(input));
                }
                _ => {}
            },
            Screen::Chat(chat) if self.prompt.is_some() => {
                let prompt = self.prompt.as_mut().expect("checked above");
                match key.code {
                    KeyCode::Esc => self.prompt = None,
                    KeyCode::Backspace => {
                        prompt.input.pop();
                    }
                    KeyCode::Char(c) => prompt.input.push(c),
                    KeyCode::Enter => match prompt.first.take() {
                        None => {
                            prompt.first = Some(std::mem::take(&mut prompt.input));
                            prompt.error = None;
                        }
                        Some(first) if *first == *prompt.input => {
                            match prompt.kind {
                                PromptKind::Passphrase => chat.change_passphrase(&first),
                                PromptKind::Decoy => chat.create_decoy(&first),
                            }
                            self.prompt = None;
                        }
                        Some(_) => {
                            prompt.input.clear();
                            prompt.error =
                                Some("They didn't match. Type the new passphrase again.".into());
                        }
                    },
                    _ => {}
                }
            }
            Screen::Chat(_)
                if key.modifiers.contains(KeyModifiers::CONTROL)
                    && key.code == KeyCode::Char('r') =>
            {
                self.toggle_recording();
            }
            Screen::Chat(_) if self.recording.is_some() && key.code == KeyCode::Esc => {
                self.recording = None;
            }
            Screen::Chat(chat) => match key.code {
                KeyCode::Enter => {
                    let text = std::mem::take(&mut self.input);
                    chat.notice = None;
                    let kind = match text.trim() {
                        "/passphrase" => Some(PromptKind::Passphrase),
                        "/decoy" => Some(PromptKind::Decoy),
                        _ => None,
                    };
                    if let Some(kind) = kind {
                        if chat.ephemeral() {
                            chat.notice = Some("There's no vault in ephemeral mode.".into());
                        } else {
                            self.prompt = Some(Prompt {
                                kind,
                                input: Zeroizing::new(String::new()),
                                first: None,
                                error: None,
                            });
                        }
                    } else {
                        chat.submit(&text);
                    }
                    self.scroll = 0;
                }
                KeyCode::Backspace => {
                    self.input.pop();
                }
                KeyCode::Esc if chat.cursor.is_some() => chat.cursor = None,
                KeyCode::Esc => self.input.clear(),
                KeyCode::Up if self.input.is_empty() => {
                    chat.move_cursor(true);
                    self.scroll = 0;
                }
                KeyCode::Down if self.input.is_empty() => chat.move_cursor(false),
                KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.input.clear()
                }
                KeyCode::Tab => {
                    chat.select_next(true);
                    self.scroll = 0;
                }
                KeyCode::BackTab => {
                    chat.select_next(false);
                    self.scroll = 0;
                }
                KeyCode::PageUp => self.scroll += 5,
                KeyCode::PageDown => self.scroll = self.scroll.saturating_sub(5),
                KeyCode::Char(c) if self.input.chars().count() < MAX_MESSAGE_CHARS => {
                    self.input.push(c);
                    if !self.input.starts_with('/') {
                        chat.typing();
                    }
                }
                _ => {}
            },
        }
        Action::None
    }

    pub fn draw(&self, f: &mut Frame) {
        match &self.screen {
            Screen::Welcome { selected } => self.draw_welcome(f, *selected),
            Screen::NewKey { key, typed, error } => draw_new_key(f, key, typed, error.as_deref()),
            Screen::Login { input, error } => draw_login(f, input, error.as_deref()),
            Screen::Unlock { input, error, .. } => draw_unlock(f, input, error.as_deref()),
            Screen::Chat(chat) => {
                self.draw_chat(f, chat);
                if let Some(p) = &self.prompt {
                    draw_prompt(f, p);
                }
            }
        }
    }

    fn draw_welcome(&self, f: &mut Frame, selected: usize) {
        let area = centered(f.area(), 62, 16);
        f.render_widget(Clear, area);
        let options = ["Create account", "Log in with account key", "Quit"];
        let mut lines = vec![
            Line::default(),
            brand(),
            Line::from(Span::styled(
                "End-to-end encrypted. No email, no phone, no logs.",
                Style::new().fg(MUTED),
            ))
            .alignment(Alignment::Center),
            Line::default(),
        ];
        for (i, label) in options.iter().enumerate() {
            let style = if i == selected {
                Style::new()
                    .fg(Color::Black)
                    .bg(ACCENT)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::new()
            };
            lines.push(
                Line::from(Span::styled(format!("  {label}  "), style))
                    .alignment(Alignment::Center),
            );
            lines.push(Line::default());
        }
        lines.push(
            Line::from(Span::styled(
                format!("Relay: {}", self.relay),
                Style::new().fg(MUTED),
            ))
            .alignment(Alignment::Center),
        );
        lines.push(hint("↑↓ choose · Enter select · Esc quit"));
        f.render_widget(Paragraph::new(lines).block(frame_block("")), area);
    }

    fn draw_chat(&self, f: &mut Frame, chat: &Chat) {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Min(3),
                Constraint::Length(3),
                Constraint::Length(1),
            ])
            .split(f.area());
        f.render_widget(Paragraph::new(top_bar(chat)), rows[0]);

        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(30), Constraint::Min(20)])
            .split(rows[1]);
        draw_contacts(f, chat, cols[0]);
        self.draw_messages(f, chat, cols[1]);

        let title = match (chat.current(), chat.cursor) {
            (Some(c), Some(id)) => format!(" Reply to {} · Esc cancel ", chat.quote(&c.id, id)),
            (Some(c), None) => format!(" To {} ", c.name),
            (None, _) => " /add <account ID> <name> to start ".into(),
        };
        let input = Paragraph::new(self.input.as_str())
            .block(frame_block(&title))
            .wrap(Wrap { trim: false });
        f.render_widget(input, rows[2]);
        let width = rows[2].width.saturating_sub(2) as usize;
        if width > 0 {
            let chars = self.input.chars().count();
            let x = rows[2].x + 1 + (chars % width) as u16;
            let y = rows[2].y + 1 + ((chars / width) as u16).min(rows[2].height.saturating_sub(3));
            f.set_cursor_position((x, y));
        }

        let footer = match (&self.recording, &chat.notice) {
            (Some((_, started)), _) => {
                let secs = started.elapsed().as_secs();
                Line::from(vec![
                    Span::styled(
                        "● recording ",
                        Style::new().fg(DANGER).add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(format!(
                        "{}:{:02} / 0:{:02}",
                        secs / 60,
                        secs % 60,
                        MAX_CLIP_MS / 1000
                    )),
                    Span::styled("  Ctrl+R send · Esc cancel", Style::new().fg(MUTED)),
                ])
            }
            (None, Some(n)) => Line::from(Span::styled(n.as_str(), Style::new().fg(ACCENT_2))),
            (None, None) => Line::from(Span::styled(
                "Enter send · ↑ select · Ctrl+R voice · Tab switch · PgUp/PgDn scroll · /help · Ctrl+X panic · Ctrl+C quit",
                Style::new().fg(MUTED),
            )),
        };
        f.render_widget(Paragraph::new(footer), rows[3]);
    }

    fn draw_messages(&self, f: &mut Frame, chat: &Chat, area: Rect) {
        let Some(contact) = chat.current() else {
            let text = vec![
                Line::default(),
                Line::from("No conversations yet."),
                Line::default(),
                Line::from(vec![
                    Span::raw("Your account ID: "),
                    Span::styled(
                        chat.identity.id.to_string(),
                        Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
                    ),
                ]),
                Line::from(Span::styled(
                    "Share it with the people you want to talk to.",
                    Style::new().fg(MUTED),
                )),
                Line::default(),
                Line::from("Add someone with /add <account ID> <name>."),
            ];
            f.render_widget(
                Paragraph::new(text)
                    .block(frame_block(" Messages "))
                    .wrap(Wrap { trim: false }),
                area,
            );
            return;
        };
        let mark = match &contact.members {
            Some(m) => format!(" · group of {}", m.len()),
            None if contact.verified => " ✓ verified".into(),
            None => " · not verified".into(),
        };
        let timer = contact
            .timer
            .map(|s| format!(" · ⏱ {}", crate::app::timer_label(s)))
            .unwrap_or_default();
        let typing = if chat.is_typing(&contact.id) {
            " · typing…"
        } else {
            ""
        };
        let title = format!(" {}{}{}{} ", contact.name, mark, timer, typing);
        let mut lines = Vec::new();
        let mut selected_at = None;
        for l in chat.lines.get(&contact.id).into_iter().flatten() {
            if let Some(quote) = &l.reply {
                lines.push(Line::from(Span::styled(
                    format!("      ↪ {quote}"),
                    Style::new().fg(MUTED),
                )));
            }
            let time = Span::styled(format!("{} ", l.time), Style::new().fg(MUTED));
            let line = match l.kind {
                LineKind::System => Line::from(vec![
                    time,
                    Span::styled(
                        l.text.as_str(),
                        Style::new().fg(MUTED).add_modifier(Modifier::ITALIC),
                    ),
                ]),
                LineKind::Received => Line::from(vec![
                    time,
                    Span::styled(
                        format!(
                            "{}: ",
                            l.from
                                .map(|f| chat.display_name(&f))
                                .unwrap_or_else(|| contact.name.clone())
                        ),
                        Style::new().fg(ACCENT_2).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        text_of(l),
                        if l.voice.is_some() {
                            Style::new().fg(ACCENT_2)
                        } else {
                            Style::new()
                        },
                    ),
                ]),
                kind => {
                    let (state, color) = match kind {
                        LineKind::Pending => (" …", MUTED),
                        LineKind::Failed => (" ✗ not sent", DANGER),
                        LineKind::Read => (" ✓✓", OK),
                        _ => (" ✓", OK),
                    };
                    Line::from(vec![
                        time,
                        Span::styled(
                            "You: ",
                            Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            text_of(l),
                            if l.voice.is_some() {
                                Style::new().fg(ACCENT_2)
                            } else {
                                Style::new()
                            },
                        ),
                        Span::styled(state, Style::new().fg(color)),
                    ])
                }
            };
            let mut line = line;
            if !l.reactions.is_empty() {
                line.spans
                    .push(Span::raw(format!("  {}", reaction_summary(&l.reactions))));
            }
            let selected = l.msg_id.is_some() && l.msg_id == chat.cursor;
            if selected {
                selected_at = Some(lines.len());
            }
            lines.push(if selected {
                line.style(Style::new().bg(SELECTED))
            } else {
                line
            });
        }
        let inner_w = area.width.saturating_sub(2).max(1) as usize;
        let inner_h = area.height.saturating_sub(2) as usize;
        let total: usize = lines
            .iter()
            .map(|l| l.width().max(1).div_ceil(inner_w))
            .sum();
        let max_scroll = total.saturating_sub(inner_h);
        let mut offset = max_scroll.saturating_sub(self.scroll.min(max_scroll));
        if let Some(at) = selected_at {
            let row: usize = lines[..at]
                .iter()
                .map(|l| l.width().max(1).div_ceil(inner_w))
                .sum();
            if row < offset {
                offset = row;
            } else if row >= offset + inner_h {
                offset = (row + 1).saturating_sub(inner_h);
            }
        }
        let para = Paragraph::new(lines)
            .block(frame_block(&title))
            .wrap(Wrap { trim: false })
            .scroll((offset.min(u16::MAX as usize) as u16, 0));
        f.render_widget(para, area);
    }
}

fn brand() -> Line<'static> {
    Line::from(vec![
        Span::styled(
            "detectline ",
            Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            " messenger ",
            Style::new()
                .fg(Color::White)
                .bg(ACCENT_2)
                .add_modifier(Modifier::BOLD),
        ),
    ])
    .alignment(Alignment::Center)
}

fn hint(text: &str) -> Line<'_> {
    Line::from(Span::styled(text, Style::new().fg(MUTED))).alignment(Alignment::Center)
}

fn frame_block(title: &str) -> Block<'_> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(ACCENT))
        .title(Span::styled(
            title,
            Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
        ))
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 2,
        width: w,
        height: h,
    }
}

fn draw_new_key(f: &mut Frame, key: &AccountKey, typed: &str, error: Option<&str>) {
    let area = centered(f.area(), 76, 20);
    f.render_widget(Clear, area);
    let shown = key.display();
    let groups: Vec<&str> = shown.split('-').collect();
    let (a, b) = groups.split_at(groups.len().div_ceil(2));
    let key_style = Style::new().fg(ACCENT).add_modifier(Modifier::BOLD);
    let mut lines = vec![
        Line::default(),
        brand(),
        Line::default(),
        Line::from("This is your account key. It is the only way to log in.")
            .alignment(Alignment::Center),
        Line::from(Span::styled(
            "Write it down and keep it safe. Nobody can recover it for you.",
            Style::new().fg(MUTED),
        ))
        .alignment(Alignment::Center),
        Line::default(),
        Line::from(Span::styled(a.join("-"), key_style)).alignment(Alignment::Center),
        Line::from(Span::styled(b.join("-"), key_style)).alignment(Alignment::Center),
        Line::default(),
        Line::from("To continue, type the last group of the key:").alignment(Alignment::Center),
        Line::from(Span::styled(
            format!("[ {typed:<4} ]"),
            Style::new().fg(Color::White).add_modifier(Modifier::BOLD),
        ))
        .alignment(Alignment::Center),
    ];
    if let Some(e) = error {
        lines.push(
            Line::from(Span::styled(e, Style::new().fg(DANGER))).alignment(Alignment::Center),
        );
    }
    lines.push(Line::default());
    lines.push(hint("Enter continue · Esc back"));
    f.render_widget(
        Paragraph::new(lines).block(frame_block(" New account ")),
        area,
    );
}

fn draw_login(f: &mut Frame, input: &str, error: Option<&str>) {
    let area = centered(f.area(), 70, 14);
    f.render_widget(Clear, area);
    let count = input.chars().filter(|c| c.is_ascii_alphanumeric()).count();
    let masked = "•".repeat(count.min(56));
    let mut lines = vec![
        Line::default(),
        brand(),
        Line::default(),
        Line::from("Paste or type your account key.").alignment(Alignment::Center),
        Line::default(),
        Line::from(Span::styled(
            if masked.is_empty() {
                "…".to_string()
            } else {
                masked
            },
            Style::new().fg(ACCENT),
        ))
        .alignment(Alignment::Center),
        Line::from(Span::styled(format!("{count}/56"), Style::new().fg(MUTED)))
            .alignment(Alignment::Center),
    ];
    if let Some(e) = error {
        lines.push(
            Line::from(Span::styled(e, Style::new().fg(DANGER))).alignment(Alignment::Center),
        );
    }
    lines.push(Line::default());
    lines.push(hint("Enter log in · Esc back"));
    f.render_widget(Paragraph::new(lines).block(frame_block(" Log in ")), area);
}

fn draw_unlock(f: &mut Frame, input: &str, error: Option<&str>) {
    let area = centered(f.area(), 70, 13);
    f.render_widget(Clear, area);
    let masked = "•".repeat(input.chars().count().min(60));
    let mut lines = vec![
        Line::default(),
        brand(),
        Line::default(),
        Line::from("Vault passphrase").alignment(Alignment::Center),
        Line::from(Span::styled(
            "Press Enter if you didn't set one.",
            Style::new().fg(MUTED),
        ))
        .alignment(Alignment::Center),
        Line::default(),
        Line::from(Span::styled(
            if masked.is_empty() {
                "…".to_string()
            } else {
                masked
            },
            Style::new().fg(ACCENT),
        ))
        .alignment(Alignment::Center),
    ];
    if let Some(e) = error {
        lines.push(
            Line::from(Span::styled(e, Style::new().fg(DANGER))).alignment(Alignment::Center),
        );
    }
    lines.push(Line::default());
    lines.push(hint("Enter unlock · Esc back"));
    f.render_widget(Paragraph::new(lines).block(frame_block(" Unlock ")), area);
}

fn draw_prompt(f: &mut Frame, p: &Prompt) {
    let area = centered(f.area(), 66, 11);
    f.render_widget(Clear, area);
    let (title, ask, note) = match (p.kind, p.first.is_none()) {
        (PromptKind::Passphrase, true) => (
            " Passphrase ",
            "New vault passphrase (leave empty to remove it)",
            "It's needed with your account key on this machine. It can't be recovered.",
        ),
        (PromptKind::Decoy, true) => (
            " Decoy vault ",
            "Passphrase for the decoy vault",
            "Must differ from your real one. Replaces any decoy made before.",
        ),
        (_, false) => (
            if p.kind == PromptKind::Decoy {
                " Decoy vault "
            } else {
                " Passphrase "
            },
            "Type it again to confirm",
            "",
        ),
    };
    let masked = "•".repeat(p.input.chars().count().min(60));
    let mut lines = vec![
        Line::default(),
        Line::from(ask).alignment(Alignment::Center),
        Line::from(Span::styled(note, Style::new().fg(MUTED))).alignment(Alignment::Center),
        Line::default(),
        Line::from(Span::styled(
            if masked.is_empty() {
                "…".to_string()
            } else {
                masked
            },
            Style::new().fg(ACCENT),
        ))
        .alignment(Alignment::Center),
    ];
    if let Some(e) = &p.error {
        lines.push(
            Line::from(Span::styled(e.as_str(), Style::new().fg(DANGER)))
                .alignment(Alignment::Center),
        );
    }
    lines.push(Line::default());
    lines.push(hint("Enter continue · Esc cancel"));
    f.render_widget(Paragraph::new(lines).block(frame_block(title)), area);
}

fn top_bar(chat: &Chat) -> Line<'_> {
    let (status, color) = match &chat.status {
        Status::Online => ("● online".to_string(), OK),
        Status::StartingTor => ("◌ starting Tor".to_string(), MUTED),
        Status::Connecting => ("◌ connecting".to_string(), MUTED),
        Status::Offline(reason) => (format!("○ offline: {reason}"), DANGER),
        Status::Replaced => ("○ logged in elsewhere".to_string(), DANGER),
    };
    let mut spans = vec![
        Span::styled(
            " detectline ",
            Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            " messenger ",
            Style::new()
                .fg(Color::White)
                .bg(ACCENT_2)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  ID "),
        Span::styled(
            chat.identity.id.to_string(),
            Style::new().add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(status, Style::new().fg(color)),
    ];
    let call = match &chat.call {
        CallState::Idle => None,
        CallState::Outgoing(_) => Some("  ☎ calling…".to_string()),
        CallState::Incoming(_) => Some("  ☎ incoming call: /answer".to_string()),
        CallState::Active(i) => {
            let secs = i.since.elapsed().as_secs();
            let mute = if chat.muted { " (muted)" } else { "" };
            Some(format!("  ☎ in call {}:{:02}{mute}", secs / 60, secs % 60))
        }
    };
    if chat.voice_mask != VoiceMask::Off {
        spans.push(Span::styled(
            format!("  mask: {}", chat.voice_mask.name()),
            Style::new().fg(ACCENT),
        ));
    }
    if let Some(call) = call {
        spans.push(Span::styled(
            call,
            Style::new().fg(ACCENT_2).add_modifier(Modifier::BOLD),
        ));
    }
    if chat.ephemeral() {
        spans.push(Span::styled("  ephemeral", Style::new().fg(ACCENT_2)));
    }
    Line::from(spans)
}

fn draw_contacts(f: &mut Frame, chat: &Chat, area: Rect) {
    let items: Vec<ListItem> = chat
        .contacts
        .iter()
        .map(|c| {
            let unread = chat.unread.get(&c.id).copied().unwrap_or(0);
            let mut spans = match c.members {
                Some(_) => vec![
                    Span::styled("# ", Style::new().fg(ACCENT_2)),
                    Span::raw(c.name.clone()),
                ],
                None => vec![Span::raw(c.name.clone())],
            };
            if c.verified {
                spans.push(Span::styled(" ✓", Style::new().fg(OK)));
            }
            if unread > 0 {
                spans.push(Span::styled(
                    format!(" ({unread})"),
                    Style::new().fg(ACCENT_2).add_modifier(Modifier::BOLD),
                ));
            }
            ListItem::new(Line::from(spans))
        })
        .collect();
    let list = List::new(items)
        .block(frame_block(" Contacts "))
        .highlight_style(
            Style::new()
                .fg(Color::Black)
                .bg(ACCENT)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("› ");
    let mut state = ListState::default();
    if !chat.contacts.is_empty() {
        state.select(Some(chat.selected));
    }
    f.render_stateful_widget(list, area, &mut state);
}

/// "👍2 ❤️": each emoji once, with a count when more than one person used it.
fn reaction_summary(reactions: &[(dlm_proto::AccountId, String)]) -> String {
    let mut counts: Vec<(&str, usize)> = Vec::new();
    for (_, e) in reactions {
        match counts.iter_mut().find(|(x, _)| x == e) {
            Some((_, n)) => *n += 1,
            None => counts.push((e, 1)),
        }
    }
    counts
        .iter()
        .map(|(e, n)| {
            if *n > 1 {
                format!("{e}{n}")
            } else {
                e.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn text_of(l: &crate::app::Line) -> String {
    match &l.voice {
        Some(_) => format!("♪ {} (/play)", l.text),
        None => l.text.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panic_key_locks_everything() {
        let identity = Arc::new(AccountKey::generate().identity());
        let mut ui = Ui::new("ws://127.0.0.1:1".into());
        ui.screen = Screen::Chat(Box::new(Chat::open(identity, None).unwrap()));
        ui.input = "half a secret".into();
        let ctrl_x = Event::Key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::CONTROL));
        assert!(matches!(ui.handle(ctrl_x), Action::Panic));
        ui.lock();
        assert!(matches!(ui.screen, Screen::Welcome { .. }));
        assert!(ui.input.is_empty());
    }
}
