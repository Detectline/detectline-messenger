# Security

## Reporting a vulnerability

Please don't open a public issue. Email **contact@detectline.ai** with what you found and how to reproduce it. You'll get a reply within a few days. Once a fix is released we're happy to credit you, or to keep you anonymous if you prefer.

## Threat model

### What it protects

| Against                                         | How                                                                                                         |
| ----------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| The relay operator reading messages             | End-to-end encryption with Olm (X3DH + Double Ratchet); the relay only sees ciphertext                      |
| A key stolen later opening old messages         | Forward secrecy: the ratchet moves on with every message                                                    |
| Someone in the middle swapping keys             | Key bundles are signed by the long-term identity key; safety numbers to verify contacts                     |
| Message length revealing content                | Every frame is padded to a multiple of 1 KiB                                                                |
| A seized relay revealing history                | The relay keeps nothing on disk; undelivered messages expire after 72 hours                                 |
| Sign-up data tying an account to a person       | No email, phone number or username; the account is a random key                                             |
| A stolen laptop revealing conversations         | No message history on disk; the vault is encrypted; `--ephemeral` writes nothing                            |
| The relay learning who messages whom            | Sealed sender: messages go over a connection that never logs in, in an envelope only the recipient can open |
| The relay or network observers learning your IP | Built-in Tor (Arti) by default; relays can run as onion services; SOCKS5 with remote DNS                    |

### What it doesn't protect

- **Connection metadata on the relay:** which account is online, when, and how much it sends. With the built-in Tor it never learns your IP address.
- **Timing correlation:** sealed sender hides who sent a message, but an operator watching closely can still try to match an anonymous connection to a logged-in one by timing. The Nym mixnet mode (`--nym`) adds mixing, delays and cover traffic against this.
- **A compromised device:** malware can read your screen, keyboard and memory.
- **A leaked account key:** anyone with it can log in as you.
- **Denial of service:** a hostile relay can drop or delay messages. It can't read or forge them.

## Cryptography

| Purpose             | Primitive                                                           | Crate            |
| ------------------- | ------------------------------------------------------------------- | ---------------- |
| Sessions            | Olm: X3DH key agreement, Double Ratchet, AES-256-CBC + HMAC-SHA-256 | vodozemac        |
| Long-term identity  | Ed25519                                                             | ed25519-dalek    |
| Identity derivation | HKDF-SHA256 from a 256-bit random account key                       | hkdf, sha2       |
| Vault encryption    | XChaCha20-Poly1305, random 192-bit nonce                            | chacha20poly1305 |
| Files               | XChaCha20-Poly1305 per 32 KiB chunk, fresh key per file, SHA-256    | chacha20poly1305 |
| Sealed envelopes    | X25519 (fresh key per envelope), HKDF-SHA256, XChaCha20-Poly1305    | x25519-dalek     |
| Vault passphrase    | Argon2id (64 MiB, 3 passes), combined with the account key by HKDF  | argon2           |
| Anonymity network   | Tor, embedded                                                       | arti-client      |
| Randomness          | Operating system CSPRNG                                             | rand (OsRng)     |
| Wiping secrets      | Zeroize on drop                                                     | zeroize          |

Only maintained, widely used implementations are used. There is no custom cryptography in this repository.
