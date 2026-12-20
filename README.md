<p align="center">
  <img src="assets/logo.png" alt="Detectline Messenger" width="420">
</p>

<h3 align="center">Say it. Nobody else hears it.</h3>

<p align="center">
  An end-to-end encrypted chat for the terminal.<br>
  No email, no phone number, no history on any server. Your account is a key, and only you hold it.
</p>

<p align="center">
  <a href="#get-started">Get started</a>
  &nbsp;&nbsp;
  <a href="#how-it-works">How it works</a>
  &nbsp;&nbsp;
  <a href="SECURITY.md">Security</a>
  &nbsp;&nbsp;
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

<br>

<p align="center">
  <img src="assets/demo.gif" alt="Two terminals: Alice and Bob chat, reply, react with emoji and turn on disappearing messages" width="100%">
</p>

## Why

Most messengers know who you are before you send a word: a phone number, an email, a contact list. Detectline Messenger starts from the other end. It asks for nothing, keeps nothing it doesn't have to, and is built so that the server couldn't read your messages even if it wanted to.

- **No sign-up data.** You get a random account key. That key is your login. There is no username, email, phone number or recovery address.
- **End-to-end encrypted.** Messages are encrypted on your machine with the Double Ratchet (Olm, via the audited [vodozemac](https://github.com/matrix-org/vodozemac) library). The relay only ever sees ciphertext.
- **Sealed sender.** The relay delivers your messages without knowing they came from you. Each one is sent over a connection that never logs in, inside an envelope only the recipient can open.
- **Forward secrecy.** Every message moves the ratchet forward. A key stolen tomorrow doesn't open what you sent today.
- **The server forgets.** The relay keeps everything in memory. Nothing is written to disk, no IP addresses are logged, and undelivered messages expire after 72 hours.
- **Nothing readable on your disk.** Message history is never written to disk. Your keys and contacts live in one encrypted vault file, or nowhere at all with `--ephemeral`. `/passphrase` adds a second lock: the vault then needs your account key and the passphrase. `/decoy` sets up a second, harmless vault that opens with a different passphrase.
- **Replies and reactions.** Press ↑ to pick a message, then answer it or react with `/react 👍`.
- **Disappearing messages.** `/timer 1h` makes new messages in a conversation vanish from both screens after an hour.
- **Read receipts and typing indicators.** On by default, encrypted like messages, and each can be turned off with `/receipts off` and `/typing off`.
- **Panic key.** `Ctrl+X` wipes the screen, drops every message and key from memory, disconnects and locks the app in one keystroke.
- **Several devices.** Log in with the same account key on up to five machines. Messages reach all of them, and what you send from one shows up on the others.
- **Group chats.** `/group` starts one and `/invite` adds people. Every message is encrypted separately for each member, so the relay never even learns that a group exists.
- **Files.** `/send` any file up to 25 MB. It's encrypted on your machine, waits in the relay's memory for up to 72 hours, and only the recipient gets the key.
- **Voice messages.** Hold a thought for up to 15 seconds and send it, encrypted like everything else and encoded at a constant bit rate so packet sizes don't follow your speech.
- **Voice masking.** `/voicemask deep`, `high` or `robot` changes how you sound in voice messages and calls before anything leaves your machine.
- **Voice calls.** Live calls go through the relay (and Tor), never peer to peer, so neither side learns the other's IP address. Audio is sent in fixed-size packets at a fixed rate, silence included.
- **Tor built in.** The client carries its own Tor (Arti), so your IP address stays hidden without installing anything else. Relays can run as onion services.
- **Mixnet mode.** For the strongest protection against traffic analysis, route through the Nym mixnet with `dlm-nym`.

## Get started

### Install

Linux and macOS:

```bash
curl -fsSL https://raw.githubusercontent.com/Detectline/detectline-messenger/main/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/Detectline/detectline-messenger/main/install.ps1 | iex
```

The script downloads the latest release for your system, checks it against the release's `SHA256SUMS`, and installs `dlm` and `dlm-relay` into your user folder (`~/.local/bin`, or `%LOCALAPPDATA%\Programs\dlm` on Windows). It needs no admin rights. Set `DLM_VERSION=v0.2.0` to pick a release or `DLM_INSTALL_DIR` to pick the folder. Read [`install.sh`](install.sh) or [`install.ps1`](install.ps1) first if you'd rather not pipe a script into your shell.

With Rust installed, `cargo install --git https://github.com/Detectline/detectline-messenger --locked dlm` works too.

You can also download the archives yourself from the [releases page](https://github.com/Detectline/detectline-messenger/releases) and check them with `sha256sum -c SHA256SUMS --ignore-missing`. To check that a release was built from this source code, see [Reproducible builds](#reproducible-builds).

### Build from source

You need [Rust](https://rustup.rs) 1.96 or newer and [CMake](https://cmake.org) (to build the Opus voice codec). On Linux, also install the ALSA headers (`libasound2-dev` on Debian and Ubuntu).

```bash
git clone https://github.com/Detectline/detectline-messenger
cd detectline-messenger
cargo build --release
```

### Run it

Run a relay (or use one someone you trust runs):

```bash
./target/release/dlm-relay --listen 127.0.0.1:7700
```

Start the client and create an account:

```bash
./target/release/dlm --relay ws://127.0.0.1:7700
```

1. Choose **Create account**. Write the account key down and keep it somewhere safe. It is shown once, and nobody can recover it for you.
2. Share your **account ID** (the short code at the top, like `K7QD-M2XA-9FZB-W4RT`) with the people you want to talk to.
3. Add a contact with `/add <account ID> <name>` and start typing.
4. Next time, choose **Log in** and paste your account key.

Put the relay behind TLS (a reverse proxy such as Caddy or nginx) and connect with `wss://` in production. The client uses rustls and prefers the post-quantum hybrid key exchange (X25519MLKEM768) when the server supports it.

### Tor

The client connects through its built-in Tor by default, so the relay never sees your IP address. The first start takes a little longer while it joins the Tor network. Relays on `localhost` are reached directly.

Run the relay as an onion service, so neither side learns where the other is:

```bash
dlm-relay --onion-dir ./relay-onion --onion-only
# prints: dlm-relay onion address: ws://<address>.onion
dlm --relay ws://<address>.onion
```

The onion keys stay in `--onion-dir`, so the address doesn't change between restarts. Connections to an onion address are end-to-end encrypted by Tor, so `ws://` is fine there.

Prefer your own Tor or another proxy? Use `--proxy socks5h://127.0.0.1:9050`; `socks5h` resolves host names through the proxy, so DNS never leaves it. `--no-tor` connects directly and shows your IP address to the relay.

### Nym mixnet

Tor hides your IP address, but someone watching traffic going in and out at the same moment can still try to match them up. The [Nym](https://nym.com) mixnet makes that much harder: packets are mixed, delayed and padded with constant cover traffic.

`dlm-nym` is a small local SOCKS5 bridge into the mixnet. It's built on its own, because the Nym SDK and the client's embedded Tor link different SQLite versions:

```bash
cargo build --release --manifest-path crates/nym-bridge/Cargo.toml
./crates/nym-bridge/target/release/dlm-nym          # prints: dlm-nym ready: socks5h://127.0.0.1:1090
dlm --relay wss://relay.example.org --nym
```

Host names are resolved through the mixnet too. Traffic leaves the mixnet at a Nym exit gateway, so the relay needs a public address (onion addresses don't work here). Messages take a few seconds longer; live calls work better over Tor.

### Panic key

Press `Ctrl+X` at any time. The client clears the terminal, drops the open account with its messages, keys and anything half-typed or half-recorded, ends any call, closes the connection to the relay and goes back to the start screen. Getting back in takes your account key (and passphrase). Start with `--panic-exit` to make the key quit the program instead.

The vault on disk is left as it is. Use `/burn` to delete it.

### Leave no trace

```bash
dlm --relay wss://relay.example.org --ephemeral
```

With `--ephemeral` nothing is written to disk. Sessions and contacts are gone when you quit, and messages that arrive while you're offline can only be read by the session that was running when they were sent.

## Using the client

| Key or command             | What it does                                                                                                                                                      |
| -------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Tab` / `Shift+Tab`        | Next / previous conversation                                                                                                                                      |
| `Enter`                    | Send the message                                                                                                                                                  |
| `Ctrl+R`                   | Start recording a voice message; press again to send, `Esc` cancels                                                                                               |
| `/play`                    | Play the last voice message in the conversation                                                                                                                   |
| `/group <name>`            | Start a group chat                                                                                                                                                |
| `/invite <account ID>`     | Add someone to the open group                                                                                                                                     |
| `/members` / `/leave`      | List the group's members / leave the group                                                                                                                        |
| `/send <path>`             | Send a file (up to 25 MB)                                                                                                                                         |
| `/save`                    | Download the last file in the conversation to `Downloads/Detectline`                                                                                              |
| `/call` / `/answer`        | Call the open contact / answer an incoming call                                                                                                                   |
| `/timer <time>`            | Disappearing messages for the open conversation: `off`, `30s`, `5m`, `1h`, `1d`, `1w`                                                                             |
| `/receipts on\|off`        | Send read receipts (✓✓ when your contact has read a message)                                                                                                      |
| `/typing on\|off`          | Send typing indicators                                                                                                                                            |
| `/voicemask <mask>`        | Mask your voice: `off`, `deep`, `high` or `robot`                                                                                                                 |
| `/hangup` / `/mute`        | End or decline a call / mute your microphone                                                                                                                      |
| `/add <account ID> [name]` | Add a contact                                                                                                                                                     |
| `/rename <name>`           | Rename the open contact                                                                                                                                           |
| `/remove`                  | Remove the open contact and forget its session                                                                                                                    |
| `/verify`                  | Show the safety number to compare with your contact                                                                                                               |
| `/verified`                | Mark the open contact as verified after comparing the safety number                                                                                               |
| `/devices`                 | List this account's other devices                                                                                                                                 |
| `/unlink <number>`         | Remove one of your devices from the relay                                                                                                                         |
| `/id`                      | Show your account ID                                                                                                                                              |
| `/clear`                   | Clear the open conversation from the screen                                                                                                                       |
| `/passphrase`              | Set, change or remove the vault passphrase                                                                                                                        |
| `/decoy`                   | Create a decoy vault that opens with a different passphrase                                                                                                       |
| `/burn`                    | Delete your vault from this machine and quit                                                                                                                      |
| `/react <emoji or name>`   | React to the selected message (or the last one you received). Names: `like` `love` `haha` `wow` `sad` `fire` `ok` `thanks`. The same reaction again takes it back |
| `↑` / `↓`                  | With an empty message box: select a message. Type and press Enter to reply to it, Esc to cancel                                                                   |
| `Ctrl+X`                   | Panic key: wipe the screen and memory, disconnect and lock (or quit with `--panic-exit`)                                                                          |
| `/quit` or `Ctrl+C`        | Quit                                                                                                                                                              |

**Verify your contacts.** Open the conversation and run `/verify`. You and your contact each see the same 60-digit safety number. Compare it in person or over a channel you already trust, then run `/verified`. An account ID is derived from its identity key, so the same ID always means the same key; verifying confirms you got the right ID from the right person. When a contact adds a new device, the client tells you. Every device's keys are signed by the account's identity key, so one verification covers all of them.

## How it works

```
┌──────────────┐        wss:// (or Tor)        ┌──────────────┐        wss:// (or Tor)        ┌──────────────┐
│   dlm (you)  │ ── padded, encrypted frames ─▶│  dlm-relay   │◀── padded, encrypted frames ── │ dlm (friend) │
│ keys + vault │                                │  RAM only    │                                │ keys + vault │
└──────────────┘                                └──────────────┘                                └──────────────┘
```

### Accounts

- The **account key** is 32 random bytes from the operating system's secure random generator, shown as 56 base32 characters in groups of four. The last characters are a checksum, so a typo is caught before you log in.
- Your long-term **Ed25519 identity key** is derived from the account key with HKDF-SHA256. The same account key always gives the same identity, so you can log in from any machine.
- Your **account ID** is the first 80 bits of the SHA-256 hash of your identity public key, as 16 base32 characters. It is safe to share; it reveals nothing about the key.

### Logging in

The relay sends a random 32-byte challenge. The client signs it together with its device key (the Curve25519 key of its Olm account), with a domain separation label, using the identity key. The relay checks the signature against the public key, and that the public key hashes to the claimed account ID. No password or key ever crosses the network.

### Sessions and messages

- Each client runs an Olm account (Curve25519 identity key, Ed25519 signing key, one-time keys). The client signs these keys with its long-term identity key and publishes the bundle to the relay, so a contact can check that the bundle really belongs to your account ID.
- To message someone for the first time, the client fetches their bundle, verifies the signature, claims one of their one-time keys and opens an Olm session (X3DH followed by the Double Ratchet).
- Every message carries the sender's account ID, identity public key and a signature binding them to the session key, all inside the ciphertext.

### Sealed sender

- The client keeps two connections to the relay. The logged-in one publishes keys and receives messages. The anonymous one never logs in, and carries everything that would show who you talk to: fetching someone's keys, sending messages, typing indicators and call audio.
- With the built-in Tor, the anonymous connection uses its own Tor circuit, so the two don't share an exit path. With `--proxy`, the client asks Tor for a separate circuit by using fresh SOCKS credentials.
- Each Olm message is wrapped in a sealed envelope. The client creates a new X25519 key pair for every envelope, does Diffie-Hellman with the recipient's account seal key, and encrypts with XChaCha20-Poly1305 under a key derived with HKDF-SHA256. The envelope reveals nothing about the sender, not even the Olm session keys that a first message would otherwise show.
- The seal key is derived from the account key, is the same on every device, and is published in each signed bundle. The sender's seal key travels inside the encrypted message, covered by the session-binding signature, so the recipient can reply.
- A connection that has made an anonymous request can't log in afterwards, so the two kinds never mix.
- Every frame on the wire, in both directions, is padded to a multiple of 1 KiB, so message length doesn't show what you said.

### Several devices

- Every device has its own Olm account and its own vault, so a device is identified by its Curve25519 key. Log in on another machine with the same account key and it becomes a new device; there's nothing to pair.
- The relay keeps one key bundle and one mailbox per device, up to five devices per account. When a sixth device publishes its keys, the one that logged in longest ago is dropped along with its mailbox. Devices that don't log in for 30 days expire.
- Sending a message means encrypting it separately for each of the recipient's devices, with a separate Olm session for each. The client refreshes a contact's device list every ten minutes. Fetching it claims a one-time key only for devices it doesn't have a session with yet.
- A copy of everything you send goes, end-to-end encrypted, to your own other devices, so each one shows the whole conversation. A new device introduces itself to your others when it first logs in.
- Calls ring on every device. The first one to answer takes the call and the others stop ringing.
- `/devices` lists your other devices and `/unlink <number>` removes one from the relay, for example a lost laptop. In `--ephemeral` mode the device removes itself when you `/quit`, and `/burn` does the same.

### Group chats

- A group is a random 80-bit ID, a name and a member list, kept in each member's vault. There's no group object on the relay.
- Every group message is sent like a direct message, as its own sealed, end-to-end encrypted Olm message to each device of each member (the approach Signal's first groups used). The relay sees ordinary messages to individual devices and can't tell they belong to a group.
- Joining and leaving are announced to every member with an encrypted group update. Anyone in a group can add people. Nobody can remove anyone but themselves, and an update from someone who isn't a member is ignored.
- Voice messages, files and disappearing timers work in groups. Calls, read receipts and typing indicators stay one to one. Groups hold up to 50 people.

### Files

- `/send <path>` reads the file, encrypts it with a fresh random 256-bit key in 32 KiB chunks (XChaCha20-Poly1305; each chunk's nonce and associated data bind it to its position, so chunks can't be reordered or swapped), and uploads the chunks to the relay under a random 128-bit ID.
- When every chunk is stored, the client sends an ordinary end-to-end encrypted message with the file name, size, chunk count, SHA-256 hash, ID and key. Only someone who can read that message can find or decrypt the file.
- `/save` downloads the chunks, checks every one and the SHA-256 of the whole file, and writes it to `Downloads/Detectline`. It never overwrites an existing file, and the name is cleaned so it can't point anywhere else.
- Uploads and downloads go over the anonymous connection. The relay holds opaque chunks, doesn't know who uploaded or fetched them, and keeps them in memory only, for 72 hours (`--file-ttl-hours`), within a total memory budget (`--file-memory-mib`, 1 GiB by default). Chunks aren't deleted on download, so every device of every recipient can fetch the file.

### Calls

- The caller sends a random 256-bit call key and call ID inside an end-to-end encrypted Olm message. Offers older than a minute are treated as missed calls.
- Audio is Opus at a constant 12 kbit/s. Every 60 ms the client sends one packet holding three 20 ms frames, sealed with XChaCha20-Poly1305 under the call key (the call ID as associated data). Every packet is the same size and they keep flowing while you're silent or muted, so the relay can't tell when anyone speaks.
- Packets travel through the relay as real-time streams: forwarded only while the recipient is online and never stored. There is no WebRTC or direct connection, so no IP address ever reaches the other side.
- A small jitter buffer reorders packets and Opus conceals lost ones. Over Tor expect around half a second to a second of delay.

### Disappearing messages

- `/timer` sets a timer for the open conversation, from 5 seconds to 4 weeks. Both sides are told and switch to the same setting.
- Every message carries its own timer inside the encrypted payload, so it disappears on time even if the two sides briefly disagree on the setting. The clock starts when a message is sent or received.
- Messages are never written to disk in the first place, so this is about the screen: a message disappears from both conversations while the app is running.
- Your contact's client honors the timer, but nothing stops a modified client, a screenshot or a camera from keeping a copy.

### Receipts and typing

- A read receipt is an ordinary end-to-end encrypted message listing the IDs of messages you've seen. Your client sends one when a message arrives in the open conversation or when you open a conversation with unread messages. A ✓✓ next to your message means it was read.
- Typing indicators are encrypted too, but they are sent as live messages: the relay passes them on only if the recipient is connected and never stores them. At most one is sent every four seconds, and only to someone you've heard from in the last two minutes.
- `/receipts off` and `/typing off` stop your client from sending them. The setting is kept in your vault.

### Voice masking

- The mask runs on your machine, on the raw audio, before it's encoded and encrypted. Nobody else ever receives your real voice.
- `deep` and `high` shift pitch by five semitones down or up with a streaming pitch shifter (two crossfaded read heads over a delay line), which moves formants along with the pitch. `robot` shifts down three semitones and adds a 60 Hz ring modulator.
- It applies to voice messages and to calls, and can be changed in the middle of a call. The status bar shows the active mask.

### The relay

- Holds key bundles and mailboxes in memory only. Restarting it erases everything.
- Forwards call audio and typing indicators only to connected accounts and never stores them.
- Keeps encrypted file chunks in memory for up to 72 hours, within a fixed memory budget. When it's full, new uploads are refused until older files expire.
- Delivers a message immediately if the recipient's device is connected, otherwise keeps the encrypted envelope for up to 72 hours (at most 1,000 per device) and deletes it as soon as it's delivered.
- Accepts bundle fetches and messages from connections that never log in. It knows where a message goes, not where it came from.
- Logs no IP addresses, account IDs or message metadata. Only aggregate counters are kept.
- Limits connection, message and key-fetch rates per connection.

### The vault

- Stores your Olm account, sessions, contacts and settings. Never your messages.
- Encrypted with XChaCha20-Poly1305. The key comes from two things, combined with HKDF-SHA256: a key derived from your account key, and your passphrase stretched with Argon2id (64 MiB, 3 passes, random 16-byte salt). Without a passphrase the empty string is used, so the account key alone opens it. With one, the account key alone isn't enough, and the passphrase alone is useless.
- If you log in and the vault is on this machine, the client asks for the passphrase. Press Enter if you didn't set one. `/passphrase` sets, changes or removes it; you type it twice in a masked prompt.
- The file always has the same layout: a salt and two equal-sized slots, at least 256 KiB each. Your vault sits in one slot. The other is filled with random bytes, which can't be told apart from an encrypted slot. Even the length of the data inside a slot is hidden.
- A fresh random nonce is used on every save, and the file is replaced atomically.

### Decoy vault

- `/decoy` asks for a second passphrase and writes a fresh, empty vault into the other slot: a new Olm account, no contacts. Log in with your account key and the decoy passphrase to open it, and add a few ordinary contacts so it looks lived in.
- If someone forces you to unlock the app, give them the decoy passphrase. Nothing in the file shows that a second vault exists: both slots are always present, the same size, and indistinguishable from random bytes.
- Each vault only reads its own messages. Messages it can't decrypt aren't acknowledged, so they wait on the relay for the other vault (and expire after 72 hours like anything else).
- The decoy publishes its own keys when it's open. Someone who starts a new conversation with you during that time reaches the decoy, not your real vault.
- The file name is a hash of your account ID, so it doesn't reveal who it belongs to.
- Secrets in memory are wiped (zeroized) when they are no longer needed, and core dumps are turned off on Linux and macOS so keys can't end up in a crash file.
- On Linux and macOS the vault is readable only by you (`0600`). On Windows it lives in your user profile (`%LOCALAPPDATA%\detectline-messenger`).

## Reproducible builds

The Linux release binaries can be rebuilt bit for bit, so you don't have to trust that they came from this source code. `scripts/build-release.sh` pins everything that would otherwise change between builds:

- the toolchain (Rust 1.97.0 in the `rust:1.97.0-bookworm` container) and the locked dependencies (`--locked`),
- the build paths, rewritten with `--remap-path-prefix` for Rust and `-ffile-prefix-map` for the C code (Opus, aws-lc),
- timestamps (`SOURCE_DATE_EPOCH` from the commit), the linker build ID, and the archive itself (sorted entries, fixed owner and times, `gzip -n`).

To check a release, check out its tag and run the same build in Docker:

```bash
git checkout v0.2.0
scripts/reproduce.sh
```

It prints the SHA-256 of the archive it built. It should match the line for your platform in the release's `SHA256SUMS`. The macOS and Windows builds use the same script and toolchain, but their linkers and archive tools don't guarantee identical output yet.

## Protocol

[PROTOCOL.md](PROTOCOL.md) describes the wire protocol, the cryptography and the vault format in enough detail to review the design or write another client.

## Project layout

| Path                        | What it is                                                                     |
| --------------------------- | ------------------------------------------------------------------------------ |
| `crates/proto`              | Wire protocol shared by the client and the relay: frames, padding, account IDs |
| `crates/relay`              | `dlm-relay`, the in-memory relay server (Tokio, WebSocket)                     |
| `crates/client`             | `dlm`, the terminal client (ratatui, crossterm, vodozemac)                     |
| `crates/nym-bridge`         | `dlm-nym`, a local SOCKS5 bridge into the Nym mixnet (built separately)        |
| `scripts`                   | Release build and the script to reproduce it                                   |
| `install.sh`, `install.ps1` | One-command install from the latest release                                    |

Built with [ratatui](https://ratatui.rs), [Tokio](https://tokio.rs), [tokio-tungstenite](https://github.com/snapview/tokio-tungstenite), [vodozemac](https://github.com/matrix-org/vodozemac), [ed25519-dalek](https://github.com/dalek-cryptography/curve25519-dalek) and [RustCrypto](https://github.com/RustCrypto).

## What it doesn't protect against

No tool protects everything. Know the limits before you rely on it:

- **The relay sees connections.** It knows which account is connected, when, and how much traffic flows. With the built-in Tor (the default) it doesn't learn your IP address.
- **Timing can link people.** Messages arrive on anonymous connections, but an operator watching closely could match one connection's activity to a logged-in account by timing: for example, a reply that leaves right after a message was delivered. Separate Tor circuits help, `--nym` helps more. Without Tor, both connections come from the same IP address and sealed sender protects much less.
- **A compromised computer is game over.** Malware on your machine can read your screen and your keys.
- **Your account key is everything.** Anyone with it can log in as you. Lose it and the account is gone for good.
- **New devices don't see the past.** A device only receives messages sent after it first logged in, and contacts pick it up within about ten minutes (sooner if it messages them). The relay can see how many devices an account has.
- **Your voice can give you away.** Calls and voice messages hide your network identity. `/voicemask` makes casual recognition much harder, but a pitch shift can be partly undone by someone who knows what they're doing, and your accent, words and way of speaking stay the same. If your voice must not be recognized, type instead.
- **Call timing is visible.** The relay can see that a call is happening between two connected accounts and how long it lasts, but not what's said.
- **A decoy isn't magic.** Someone who copies your vault file before and after you use it can see which slot changed. Your contacts' clients also know who you really talk to, and the relay can see that messages arrive for you that the open vault never picks up.
- **File sizes show.** The relay sees how many chunks a file has, so it knows its approximate size, and anyone with the file ID can download the encrypted chunks.
- **Groups trust their members.** Any member can add anyone, and every member sees the member list. Removing someone who won't leave means starting a new group.
- **Not independently audited.** vodozemac has been audited; this application has not.

See [SECURITY.md](SECURITY.md) for the full threat model and how to report a vulnerability.

## Contributing

Pull requests go to the `development` branch, never to `main`. Run `cargo fmt`, `cargo clippy --all-targets -- -D warnings` and `cargo test` before you open one. [CONTRIBUTING.md](CONTRIBUTING.md) has the details.

## License

[MIT](LICENSE)
