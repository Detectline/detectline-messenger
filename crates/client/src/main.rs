use clap::Parser;
use crossterm::event::{DisableBracketedPaste, EnableBracketedPaste, EventStream};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use dlm::app::{CallState, Chat};
use dlm::net::{self, NetConfig};
use dlm::tor::TorMode;
use dlm::tui::{Action, Screen, Ui};
use dlm::vault::Vault;
use dlm::voice::call::CallEngine;
use futures_util::StreamExt;
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use std::io::{self, Stdout};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::mpsc;

/// End-to-end encrypted chat for the terminal. No email, no phone number, no logs.
#[derive(Parser)]
#[command(name = "dlm", version, about)]
struct Args {
    /// Relay address, ws:// or wss://
    #[arg(long, env = "DLM_RELAY")]
    relay: String,

    /// SOCKS5 proxy, e.g. socks5h://127.0.0.1:9050 for Tor. Host names are resolved by the proxy.
    #[arg(long, env = "DLM_PROXY")]
    proxy: Option<String>,

    /// Go through the Nym mixnet via a running `dlm-nym` bridge (127.0.0.1:1090). Stronger against
    /// timing analysis than Tor, with a few seconds of delay; not suited to live calls.
    #[arg(long, conflicts_with_all = ["proxy", "no_tor"])]
    nym: bool,

    /// Connect directly instead of through the built-in Tor. Your IP address is visible to the relay.
    #[arg(long)]
    no_tor: bool,

    /// Write nothing to disk: no vault, no contacts, no sessions kept after you quit.
    #[arg(long)]
    ephemeral: bool,

    /// Folder for the encrypted vault (default: the OS's local data folder).
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Make the panic key (Ctrl+X) quit the program instead of locking it.
    #[arg(long)]
    panic_exit: bool,
}

type Term = Terminal<CrosstermBackend<Stdout>>;

const NYM_BRIDGE: &str = "socks5h://127.0.0.1:1090";

fn setup() -> io::Result<Term> {
    enable_raw_mode()?;
    execute!(io::stdout(), EnterAlternateScreen, EnableBracketedPaste)?;
    Terminal::new(CrosstermBackend::new(io::stdout()))
}

fn restore() {
    let _ = disable_raw_mode();
    let _ = execute!(io::stdout(), DisableBracketedPaste, LeaveAlternateScreen);
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dlm::harden::disable_core_dumps();
    let args = Args::parse();
    let data_dir = match (&args.data_dir, args.ephemeral) {
        (_, true) => None,
        (Some(d), false) => Some(d.clone()),
        (None, false) => Some(
            Vault::default_dir()
                .ok_or_else(|| anyhow::anyhow!("no data folder; use --data-dir or --ephemeral"))?,
        ),
    };
    let proxy = if args.nym {
        Some(NYM_BRIDGE.to_string())
    } else {
        args.proxy.clone()
    };
    let direct = args.no_tor || proxy.is_some() || is_local(&args.relay);
    let tor = match (&data_dir, direct) {
        (_, true) => TorMode::Off,
        (Some(d), false) => TorMode::Persistent(d.join("tor")),
        (None, false) => TorMode::Ephemeral,
    };
    let cfg = NetConfig {
        relay: args.relay.clone(),
        proxy,
        tor,
    };
    net::check_config(&cfg)?;
    if cfg.tor == TorMode::Off && cfg.proxy.is_none() && !is_local(&cfg.relay) {
        eprintln!("Warning: connecting without Tor. The relay can see your IP address.");
    }

    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore();
        default_hook(info);
    }));

    let mut terminal = setup()?;
    let result = run(&mut terminal, cfg, data_dir, args.panic_exit).await;
    let _ = terminal.clear();
    restore();
    result
}

fn is_local(relay: &str) -> bool {
    let rest = relay
        .trim_start_matches("wss://")
        .trim_start_matches("ws://");
    let host = if rest.starts_with('[') {
        rest.split(']')
            .next()
            .unwrap_or_default()
            .trim_start_matches('[')
    } else {
        rest.split(['/', ':']).next().unwrap_or_default()
    };
    host == "localhost" || host == "::1" || host.starts_with("127.") || host.ends_with(".localhost")
}

async fn run(
    terminal: &mut Term,
    cfg: NetConfig,
    data_dir: Option<PathBuf>,
    panic_exit: bool,
) -> anyhow::Result<()> {
    let mut ui = Ui::new(cfg.relay.clone());
    let mut input = EventStream::new();
    let (event_tx, mut event_rx) = mpsc::channel(256);
    let mut outbox: Option<mpsc::Sender<dlm_proto::ClientMsg>> = None;
    let mut engine: Option<([u8; 16], CallEngine)> = None;
    let mut net_task: Option<tokio::task::JoinHandle<()>> = None;

    let mut tick = tokio::time::interval(std::time::Duration::from_millis(250));
    loop {
        terminal.draw(|f| ui.draw(f))?;
        tokio::select! {
            _ = tick.tick() => {
                ui.tick();
                if let Screen::Chat(chat) = &mut ui.screen {
                    chat.tick();
                }
            }
            ev = input.next() => match ev {
                Some(Ok(ev)) => match ui.handle(ev) {
                    Action::Quit => break,
                    Action::Panic => {
                        engine = None;
                        outbox = None;
                        if let Some(task) = net_task.take() {
                            task.abort();
                        }
                        while event_rx.try_recv().is_ok() {}
                        ui.lock();
                        terminal.clear()?;
                        if panic_exit {
                            break;
                        }
                    }
                    Action::Login(key) => {
                        let identity = Arc::new(key.identity());
                        drop(key);
                        let vault = data_dir.as_deref().map(|d| Vault::new(d, &identity));
                        if vault.as_ref().is_some_and(Vault::exists) {
                            ui.screen = Screen::Unlock { identity, input: Default::default(), error: None };
                            continue;
                        }
                        let chat = match Chat::open(identity.clone(), vault) {
                            Ok(chat) => chat,
                            Err(e) => {
                                ui.screen = Screen::Login { input: Default::default(), error: Some(e.to_string()) };
                                continue;
                            }
                        };
                        let (tx, rx) = mpsc::channel(1024);
                        net_task = Some(net::spawn(
                            cfg.clone(),
                            identity,
                            chat.device(),
                            rx,
                            event_tx.clone(),
                        ));
                        outbox = Some(tx);
                        ui.screen = Screen::Chat(Box::new(chat));
                    }
                    Action::Unlock(identity, passphrase) => {
                        let vault = data_dir.as_deref().map(|d| Vault::new(d, &identity));
                        let chat = match Chat::unlock(identity.clone(), vault, &passphrase) {
                            Ok(chat) => chat,
                            Err(e) => {
                                ui.screen = Screen::Unlock { identity, input: Default::default(), error: Some(e.to_string()) };
                                continue;
                            }
                        };
                        let (tx, rx) = mpsc::channel(1024);
                        net_task = Some(net::spawn(
                            cfg.clone(),
                            identity,
                            chat.device(),
                            rx,
                            event_tx.clone(),
                        ));
                        outbox = Some(tx);
                        ui.screen = Screen::Chat(Box::new(chat));
                    }
                    Action::None => {}
                },
                Some(Err(_)) | None => break,
            },
            Some(ev) = event_rx.recv() => {
                if let Screen::Chat(chat) = &mut ui.screen {
                    chat.on_net(ev);
                }
            }
        }
        if let Screen::Chat(chat) = &mut ui.screen {
            if let Some(tx) = &outbox {
                for msg in chat.outbox.drain(..) {
                    let _ = tx.try_send(msg);
                }
            }
            let wanted = match &chat.call {
                CallState::Active(info) => Some(info.clone()),
                _ => None,
            };
            let running = engine.as_ref().map(|(id, _)| *id);
            if running != wanted.as_ref().map(|i| i.call_id) {
                engine = None;
                if let (Some(info), Some(tx)) = (wanted, &outbox) {
                    match CallEngine::start(
                        info.peer,
                        info.device.clone().unwrap_or_default(),
                        info.media_key(),
                        tx.clone(),
                    ) {
                        Ok(e) => engine = Some((info.call_id, e)),
                        Err(e) => {
                            chat.notice = Some(format!("Audio failed: {e}"));
                            chat.hang_up("Call ended: no audio device.");
                        }
                    }
                }
            }
            if let Some((_, e)) = &engine {
                e.muted
                    .store(chat.muted, std::sync::atomic::Ordering::Relaxed);
                e.mask.store(
                    chat.voice_mask.to_u8(),
                    std::sync::atomic::Ordering::Relaxed,
                );
                for data in chat.media_in.drain(..) {
                    e.receive(data);
                }
            } else {
                chat.media_in.clear();
            }
            for clip in chat.play_requests.drain(..) {
                match dlm::voice::codec::decode_clip(&clip) {
                    Ok(samples) => dlm::voice::audio::play(samples),
                    Err(e) => chat.notice = Some(format!("Can't play that voice message: {e}")),
                }
            }
            if chat.quit {
                break;
            }
        }
    }
    drop(engine);
    drop(outbox);
    Ok(())
}
