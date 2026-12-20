# Contributing to Detectline Messenger

Thanks for helping out. This is a privacy tool, so every change is held to one question first: does it leak anything that wasn't leaking before?

## Branches

| Branch        | What it is                                           | Who writes to it                           |
| ------------- | ---------------------------------------------------- | ------------------------------------------ |
| `main`        | The released code.                                   | Only maintainers, by merging `development` |
| `development` | The next release. Every pull request is merged here. | Maintainers, by merging pull requests      |
| your branch   | One change: a fix, a feature or a doc update.        | You                                        |

1. Branch off `development`: `git switch -c fix/vault-nonce origin/development`.
2. Open a pull request into **`development`**. Pull requests into `main` are closed.
3. A maintainer reviews it and squash-merges it into `development`.
4. When `development` is ready for a release, a maintainer merges it into `main`.

Nobody pushes to `main` or `development` directly, maintainers included.

Name branches with a prefix: `feat/…`, `fix/…`, `docs/…` or `chore/…`.

## Setup

You need Rust 1.96 or newer ([rustup](https://rustup.rs)) and CMake. On Linux, also install the ALSA headers (`libasound2-dev`).

```bash
cargo build
cargo run -p dlm-relay -- --listen 127.0.0.1:7700
cargo run -p dlm -- --relay ws://127.0.0.1:7700 --ephemeral
```

Open a second terminal with another `--ephemeral` client to talk to yourself.

## Before you open a pull request

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
```

- **Keep it small.** One change per pull request.
- **Add tests** for bug fixes and new behavior, especially anything in the protocol, the vault or the crypto glue.
- **Don't write your own crypto.** Use vodozemac, ed25519-dalek and the RustCrypto crates. If you think something needs a new primitive, open an issue first.
- **No logging of user data.** The relay must never log IP addresses, account IDs, message sizes or timing. The client must never write messages to disk.
- **No new dependencies without a reason.** Every crate is code that runs next to someone's keys. Say why you need it in the pull request.
- **Wipe secrets.** Types that hold key material implement `Zeroize` / `ZeroizeOnDrop`.

## Writing the pull request

- A short imperative title: "Pad relay errors to the frame size".
- In the description: what changed, why, how you tested it, and whether it changes the wire protocol or the vault format. If it does, update [PROTOCOL.md](PROTOCOL.md) in the same pull request.
- Code, comments, commit messages and UI text are in English.

## Releases

1. A maintainer merges `development` into `main` and tags the merge commit, for example `git tag v0.2.0 && git push origin v0.2.0`.
2. The tag starts the release workflow (`.github/workflows/release.yml`). It's the only workflow in the repository and it never runs on pull requests.
3. It builds `dlm` and `dlm-relay` for Linux, macOS and Windows with `scripts/build-release.sh`, writes `SHA256SUMS`, and creates a draft release with everything attached.
4. Before publishing the draft, a maintainer runs `scripts/reproduce.sh` on the tag and checks that the Linux hashes match.

Bump `version` in the root `Cargo.toml` before tagging.

## Security issues

Don't open a public issue. See [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
