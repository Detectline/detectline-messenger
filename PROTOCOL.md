# Detectline Messenger protocol

This document describes protocol version **2**: how clients talk to the relay, how they talk to each other through it, and how they store state on disk. It is written for people who want to review the design or write another client. The code in `crates/proto` and `crates/client` is the reference; if the two disagree, the code wins and this document has a bug.

## Contents

1. [Conventions](#1-conventions)
2. [Accounts and keys](#2-accounts-and-keys)
3. [Transport and framing](#3-transport-and-framing)
4. [Connections and login](#4-connections-and-login)
5. [Relay messages](#5-relay-messages)
6. [Key bundles and devices](#6-key-bundles-and-devices)
7. [End-to-end messages](#7-end-to-end-messages)
8. [Sealed envelopes](#8-sealed-envelopes)
9. [Message contents](#9-message-contents)
10. [Groups](#10-groups)
11. [Files](#11-files)
12. [Calls](#12-calls)
13. [Safety numbers](#13-safety-numbers)
14. [The vault](#14-the-vault)
15. [Limits](#15-limits)

## 1. Conventions

- **base64** means standard base64 **without padding** (RFC 4648 §4). Decoders accept trailing `=`.
- **Crockford** means Crockford's base32 alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, upper case, without padding. Decoders also accept lower case and read `I`/`L` as `1` and `O` as `0`. Dashes and spaces between groups are ignored.
- `||` is byte concatenation. `HKDF` is HKDF-SHA256 (RFC 5869). `SHA256` and `SHA512` are from FIPS 180-4.
- Every signature, hash and key derivation starts with a context label like `detectline-messenger/auth/v2`. A label is used for one purpose only, and its version changes when its input changes.
- JSON messages are objects with a type field (`t` for relay messages, `kind` for message contents) whose value is a `snake_case` name. Unknown fields are ignored.

## 2. Accounts and keys

### Account key

An account is 32 random bytes, the **account key**. Nothing else identifies a person, and nothing about it is stored anywhere but where its owner puts it.

It is shown to people as 56 Crockford characters in groups of four:

```
display = Crockford(key || check)                 35 bytes → 56 characters
check   = SHA256("detectline-messenger/key-check/v1" || key)[0..3]
```

The 3-byte checksum catches typos before any key is derived.

### Derived keys

```
prk = HKDF-Extract(salt = "detectline-messenger/account-key/v1", ikm = key)

identity seed = HKDF-Expand(prk, "identity-signing-key", 32)   Ed25519 signing key
vault key     = HKDF-Expand(prk, "vault-key", 32)              see §14
seal secret   = HKDF-Expand(prk, "seal-key", 32)               X25519 secret, see §8
```

The **identity key** is the Ed25519 public key of the identity seed. The **seal key** is the X25519 public key of the seal secret.

### Account ID

```
account ID = SHA256("detectline-messenger/account-id/v1" || identity key)[0..10]
```

80 bits, written as 16 Crockford characters in groups of four (`K7QD-M2XA-9FZB-W4RT`). Anyone holding an identity key can check that it belongs to an account ID; nobody can go the other way.

## 3. Transport and framing

Clients connect to the relay over WebSocket (`ws://` or `wss://`). The client prefers TLS 1.3 with the X25519MLKEM768 hybrid key exchange. Over an onion service, Tor provides the encryption and `ws://` is used.

Every WebSocket message is one binary **frame**:

```
frame = length (u32, big-endian) || JSON || zero bytes
```

The frame is padded with zeros to a multiple of **1024 bytes**, so its size reveals only roughly how big the message is. Frames are at most 64 KiB. A receiver rejects a frame that isn't a multiple of 1024 bytes, whose length points past its end, or whose padding isn't all zeros.

## 4. Connections and login

When a connection opens, the relay sends a challenge:

```json
{ "t": "challenge", "version": 2, "nonce": "<32 random bytes, base64>" }
```

A client checks the version and then either logs in or stays anonymous. A connection can't do both.

### Logged-in connection

Used to publish keys, receive messages and acknowledge them.

```json
{
  "t": "auth",
  "account_id": "K7QDM2XA9FZBW4RT",
  "identity_key": "<Ed25519 public key, base64>",
  "device": "<device key, base64>",
  "signature": "<Ed25519 signature, base64>"
}
```

```
signature = Sign(identity seed, "detectline-messenger/auth/v2" || nonce || device key)
```

The **device key** is the Curve25519 identity key of the device's Olm account (§6). The relay checks that the identity key hashes to the account ID and that the signature is valid, then replies `{"t":"auth_ok"}` and delivers anything waiting in that device's mailbox. If the same device logs in again elsewhere, the older connection gets `{"t":"replaced"}` and is closed.

A connection that hasn't logged in within 15 seconds is closed, unless it has become anonymous.

### Anonymous connection

A connection that sends `fetch_bundle`, `send`, `live`, `stream`, `put_chunk`, `get_chunk` or `ping` before logging in becomes anonymous. From then on it can't log in. Clients keep one anonymous connection open next to the logged-in one and send everything that links them to another person over it (§8), using a separate Tor circuit.

Any connection idle for 120 seconds is closed. Clients send `{"t":"ping"}` every 30 seconds and get `{"t":"pong"}`.

## 5. Relay messages

### Client to relay

| `t`              | Fields                                              | Login needed | Meaning                                                                    |
| ---------------- | --------------------------------------------------- | ------------ | -------------------------------------------------------------------------- |
| `auth`           | `account_id`, `identity_key`, `device`, `signature` | –            | Log in (§4)                                                                |
| `publish_bundle` | `bundle`                                            | yes          | Store this device's key bundle (§6)                                        |
| `remove_device`  | `device`                                            | yes          | Delete one of your devices: its bundle and mailbox                         |
| `ack`            | `ids` (≤ 1000)                                      | yes          | Delete delivered messages from this device's mailbox                       |
| `fetch_bundle`   | `account_id`, `known` (device keys, optional)       | no           | Get every device's bundle; claim a one-time key for devices not in `known` |
| `send`           | `to`, `device`, `reference`, `ciphertext`           | no           | Queue a message for one device                                             |
| `live`           | `to`, `device`, `ciphertext`                        | no           | Pass a message to a connected device; never stored                         |
| `stream`         | `to`, `device`, `data`                              | no           | Pass call audio to a connected device; never stored                        |
| `put_chunk`      | `blob`, `index`, `total`, `data`                    | no           | Store one encrypted file chunk (§11)                                       |
| `get_chunk`      | `blob`, `index`                                     | no           | Fetch one encrypted file chunk                                             |
| `ping`           |                                                     | no           | Keep the connection open                                                   |

### Relay to client

| `t`            | Fields                          | Meaning                                                      |
| -------------- | ------------------------------- | ------------------------------------------------------------ |
| `challenge`    | `version`, `nonce`              | First message on every connection                            |
| `auth_ok`      |                                 | Logged in                                                    |
| `replaced`     |                                 | The same device logged in elsewhere; the connection closes   |
| `bundle`       | `account_id`, `bundles`         | Reply to `fetch_bundle`. Empty if the account has no devices |
| `deliver`      | `id`, `ciphertext`              | A message from the mailbox. Stays there until acknowledged   |
| `accepted`     | `reference`                     | A `send` was queued                                          |
| `keys_low`     | `remaining`                     | This device has fewer than 10 one-time keys left             |
| `live`         | `ciphertext`                    | A live message                                               |
| `stream`       | `data`                          | Call audio                                                   |
| `chunk_stored` | `blob`, `index`                 | A chunk was stored                                           |
| `chunk`        | `blob`, `index`, `data`         | A chunk, as requested                                        |
| `chunk_error`  | `blob`, `index`, `code`         | A chunk request failed                                       |
| `error`        | `code`, `reference` (or `null`) | A request failed; `reference` matches a `send`               |
| `pong`         |                                 | Reply to `ping`                                              |

Error codes: `unauthorized`, `bad_request`, `rate_limited`, `mailbox_full`, `too_large`, `unsupported_version`, `unknown_device`, `not_found`, `storage_full`.

Nothing the relay sends identifies who sent a message.

## 6. Key bundles and devices

Each device has its own Olm account ([vodozemac](https://github.com/matrix-org/vodozemac), libolm-compatible). Its Curve25519 identity key is the **device key**. A device publishes a bundle after logging in:

```json
{
  "identity_key": "<account Ed25519 key, base64>",
  "curve_key": "<device Curve25519 key, base64>",
  "signing_key": "<device Ed25519 key, base64>",
  "seal_key": "<account X25519 seal key, base64>",
  "signature": "<base64>",
  "one_time_keys": [{ "id": "...", "key": "<base64>" }],
  "fallback_key": { "id": "...", "key": "<base64>" }
}
```

```
signature = Sign(identity seed,
                 "detectline-messenger/bundle/v2" || account ID || curve_key || signing_key || seal_key)
```

The one-time keys and fallback key are covered by Olm's own signatures, not this one. The relay only accepts a bundle whose signature is valid and whose `curve_key` is the device that logged in. A device publishes up to 100 one-time keys (clients publish 50) and publishes more when it gets `keys_low`.

`fetch_bundle` returns every device of an account. For each device not listed in `known`, the relay hands out one one-time key and deletes it. When they run out, clients use the fallback key.

An account has at most **5** devices. When a sixth publishes, the device that published longest ago is dropped with its mailbox. A device that hasn't published for 30 days expires. A device's mailbox holds at most 1000 messages for at most 72 hours.

Every device signature traces back to the account's identity key, so a contact verified once (§13) is verified on all their devices.

## 7. End-to-end messages

Messages between devices use Olm 1:1 sessions: Triple Diffie-Hellman to start, then the Double Ratchet, giving forward secrecy and break-in recovery.

To send to an account, a client encrypts the message separately for each of its devices, starting a new outbound Olm session from the device's bundle if it has none. Clients keep up to 3 sessions per device and try them newest first when decrypting. The device list is refreshed at least every 10 minutes.

Every Olm plaintext is this JSON (the payload):

```json
{
  "from": "K7QDM2XA9FZBW4RT",
  "identity_key": "<sender Ed25519 identity key, base64>",
  "curve_key": "<sender device key, base64>",
  "seal_key": "<sender seal key, base64>",
  "binding": "<base64>",
  "kind": "text",
  "...": "the fields of the content, §9"
}
```

```
binding = Sign(sender identity seed,
               "detectline-messenger/session-binding/v2" || account ID || curve_key || seal_key)
```

A receiver accepts a payload only if `identity_key` hashes to `from`, `binding` is valid, and `curve_key` is the device key of the Olm session the message arrived on. This ties the Olm session to an account, so a device can't claim to be someone else.

A device's own other devices are contacts like any other: messages you send are copied to them (§9, `sent`).

## 8. Sealed envelopes

The Olm message is not sent as is. A first message (`PreKey`) contains the sender's device key in clear, which the relay could look up in its bundles. So every Olm message is put in a **sealed envelope** addressed to the recipient account's seal key:

```
e         = fresh X25519 secret, E = its public key
shared    = X25519(e, recipient seal key)          rejected if all zeros
key       = HKDF(salt = "detectline-messenger/seal/v1", ikm = shared,
                 info = E || recipient seal key, 32)
nonce     = 24 random bytes
plaintext = Olm message type (1 byte) || Olm message bytes
sealed    = XChaCha20-Poly1305(key, nonce, plaintext, aad = recipient seal key)

ciphertext = "s:" || base64(E || nonce || sealed)
```

This `ciphertext` is what goes into `send` and `live`. The recipient opens it with its seal secret and then decrypts the Olm message. The envelope contains nothing about the sender. The sender's seal key arrives inside the payload (§7), so the recipient can reply without fetching a bundle.

Clients send `fetch_bundle`, `send`, `live`, `stream`, `put_chunk` and `get_chunk` over the anonymous connection, so the relay learns where a message goes but not who sent it.

Messages a device can't decrypt aren't acknowledged. They stay in the mailbox until they expire, since they may belong to the account's other vault (§14).

## 9. Message contents

The `kind` field of the payload says what it carries. Optional fields are left out when empty.

| `kind`          | Fields                                                               | Meaning                                                                         |
| --------------- | -------------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| `text`          | `body`, `expires`?, `id`?, `reply_to`?                               | A message. `body` is at most 4000 characters                                    |
| `voice`         | `clip`, `millis`, `expires`?, `id`?                                  | A voice message: Opus packets (§12), base64. At most 15 seconds                 |
| `file`          | `name`, `size`, `blob`, `key`, `chunks`, `sha256`, `expires`?, `id`? | A file (§11)                                                                    |
| `read`          | `ids`                                                                | Read receipt: these message IDs were seen                                       |
| `typing`        |                                                                      | Typing indicator. Sent with `live` at most every 4 seconds; shown for 6         |
| `react`         | `id`, `emoji` (string or `null`)                                     | Reaction to a message; `null` takes it back. At most 8 characters, no ASCII     |
| `timer`         | `secs` (number or `null`)                                            | Disappearing-message setting for the conversation: 5 seconds to 4 weeks, or off |
| `call_offer`    | `call`, `key`, `sent_at`                                             | Start a call (§12)                                                              |
| `call_answer`   | `call`                                                               | Accept a call                                                                   |
| `call_end`      | `call`                                                               | Hang up, decline, or stop ringing                                               |
| `sent`          | `to`, `message` (a content)                                          | Copy of something sent to `to`, for your other devices                          |
| `device`        |                                                                      | A new device introducing itself to its account's other devices                  |
| `group_update`  | `group`, `name`, `members`                                           | A group's name and members (§10)                                                |
| `group_message` | `group`, `message` (a content)                                       | A message in a group (§10)                                                      |

- `id` is a random 64-bit message ID chosen by the sender. `read`, `react` and `reply_to` refer to it.
- `expires` is in seconds. Each device deletes the message that long after sending or receiving it.
- `sent` and `device` are only accepted from your own account. Everything else from your own account is ignored, except `group_update` and `group_message`.

## 10. Groups

A group is an 80-bit random ID (written like an account ID), a name and a member list. Groups exist only in members' vaults; the relay has no notion of them.

A group message is `group_message` with the actual content inside, sent as a normal end-to-end message to every device of every other member and to your own other devices. The relay sees separate messages to separate devices.

`group_update` carries the full member list and goes to everyone in it (and anyone leaving it) whenever someone joins or leaves. A receiver applies these rules:

- From someone who isn't a member: ignored, unless it adds the receiver, in which case the receiver joins.
- New members in the list are added. Groups hold at most 50 people.
- The sender missing from the list means they left. Nobody else can be removed.

## 11. Files

Files of up to 25 MiB are encrypted by the sender and kept in the relay's memory.

```
key    = 32 random bytes
blob   = 16 random bytes                        the file's ID on the relay
total  = ceil(size / 32768)
for each 32 KiB piece i (0-based):
  nonce   = blob || i (u32, big-endian) || 0x00000000
  aad     = "detectline-messenger/file/v1" || blob || i (u32 BE) || total (u32 BE)
  chunk_i = XChaCha20-Poly1305(key, nonce, piece_i, aad)
```

The sender uploads each chunk with `put_chunk` (base64 `blob` and `data`), then sends a `file` content with `blob`, `key`, `chunks = total`, `size` and the SHA-256 of the whole file, all base64. The recipient fetches the chunks with `get_chunk`, decrypts each, joins them, and keeps the file only if the size and SHA-256 match.

On the relay, a chunk is at most 32 KiB + 16 bytes and a file at most 820 chunks. The first write of each chunk wins. Chunks are kept for 72 hours by default within a fixed memory budget, after which they're deleted; downloading doesn't delete them, so every recipient device can fetch them. When the budget is full, `put_chunk` fails with `storage_full`.

## 12. Calls

Audio is Opus at 16 kHz mono, constant bit rate 12 kbit/s, 20 ms frames. At this rate every frame is exactly 30 bytes, so packet sizes don't follow speech; a frame of any other size isn't sent.

The caller picks a 16-byte call ID and a 32-byte media key and sends `call_offer` (`call` and `key` base64, `sent_at` in Unix seconds) to every device of the callee. Offers older than 60 seconds are ignored. The first device to answer with `call_answer` takes the call; the caller sends `call_end` to the others, and the callee's own devices stop ringing when they see its `sent` copy.

Every 60 ms each side sends a `stream` to the other's device with three frames:

```
plaintext = sequence number (u32, big-endian) || frame_1 || frame_2 || frame_3     94 bytes
data      = base64(nonce || XChaCha20-Poly1305(media key, nonce, plaintext, aad = call ID))
```

The nonce is 24 random bytes. Silence is sent like speech, so traffic is the same size and rate for the whole call. Receivers put packets back in order with a small jitter buffer that holds at most 32 packets and drops packets that arrive after their turn.

## 13. Safety numbers

Two people confirm they hold each other's real identity keys by comparing a 60-digit number:

```
(a, b) = the two Ed25519 identity keys, smaller first (byte order)
d      = SHA512("detectline-messenger/safety-number/v1" || a || b)
repeat 5200 times: d = SHA512(d || a || b)
number = for each 5-byte piece of d[0..60]: (piece as a big-endian integer) mod 100000, as 5 digits
```

12 groups of 5 digits. Both sides get the same number.

## 14. The vault

A device's Olm account, sessions, contacts, groups and settings are kept in one file. Messages are never written to disk.

The file name is the first 16 bytes of `SHA256("detectline-messenger/vault-name/v1" || account ID)` in hex, plus `.vault`.

```
file = "DLMV2" || salt (16 bytes) || slot length L (u32, big-endian) || slot 0 (L bytes) || slot 1 (L bytes)
```

L is at least 256 KiB and grows in 64 KiB steps. A slot is either random bytes or:

```
slot = masked length (4 bytes) || nonce (24 bytes) || ciphertext || random bytes up to L
```

Each slot is opened with the account key and a passphrase (the empty string if none is set):

```
stretched = Argon2id(passphrase, salt, memory = 64 MiB, passes = 3, lanes = 1, output = 32)
prk       = HKDF-Extract(salt = "detectline-messenger/vault-slot/v2", ikm = vault key || stretched)
slot key  = HKDF-Expand(prk, "slot-key", 32)
mask      = HKDF-Expand(prk, "length-mask", 4)

masked length = (ciphertext length as u32 big-endian) XOR mask
ciphertext    = XChaCha20-Poly1305(slot key, nonce, JSON state,
                                   aad = "DLMV2" || account ID || slot index (1 byte))
```

A client tries both slots with the key it derived and uses whichever opens. Because an unused slot is random bytes, the file looks the same whether one or two slots are in use: the second can hold a decoy vault with a different passphrase. Saving rewrites only the client's own slot and the random padding, never the other slot's bytes. Version 1 files (`"DLMV1" || nonce || ciphertext`, keyed by the vault key alone) are still read and are rewritten as version 2.

## 15. Limits

| Limit                                    | Value                                                   |
| ---------------------------------------- | ------------------------------------------------------- |
| Frame size                               | 64 KiB, padded to 1 KiB                                 |
| `ciphertext` in `send` / `live`          | 48 KiB                                                  |
| `data` in `stream`                       | 2 KiB                                                   |
| One-time keys per bundle                 | 100                                                     |
| Devices per account                      | 5                                                       |
| Mailbox per device                       | 1000 messages, 72 hours                                 |
| Bundles                                  | expire after 30 days without a publish                  |
| Requests per connection                  | 10 per second, bursts of 40; `fetch_bundle` counts as 5 |
| `stream` per connection                  | 30 per second, bursts of 60                             |
| `put_chunk` / `get_chunk` per connection | 40 per second, bursts of 80                             |
| File size                                | 25 MiB (820 chunks of 32 KiB)                           |
| File storage                             | 72 hours, 1 GiB in total by default                     |
| Text message                             | 4000 characters                                         |
| Voice message                            | 15 seconds                                              |
| Group                                    | 50 people                                               |
| Login                                    | within 15 seconds                                       |
| Idle connection                          | 120 seconds                                             |
