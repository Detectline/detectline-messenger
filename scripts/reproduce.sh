#!/usr/bin/env bash
# Rebuilds the Linux release in the same container the release workflow uses and prints the
# SHA-256 of the result. Compare it with SHA256SUMS on the release page.
#
#   git checkout v0.2.0
#   scripts/reproduce.sh
#
# Needs Docker and a clean checkout of the tag.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
if [[ -n "$(git status --porcelain)" ]]; then
  echo "The checkout has local changes; the build wouldn't match. Commit or stash them first." >&2
  exit 1
fi
case "$(uname -m)" in
  x86_64 | amd64) name=linux-x86_64 ;;
  aarch64 | arm64) name=linux-aarch64 ;;
  *) echo "Release builds exist for x86_64 and aarch64 only." >&2; exit 1 ;;
esac

docker run --rm -v "$root":/src -w /src \
  -e RUSTUP_TOOLCHAIN=1.97.0 -e CARGO_TARGET_DIR=/tmp/dlm-target \
  rust:1.97.0-bookworm bash -c "
    apt-get update -qq && apt-get install -y -qq --no-install-recommends cmake libasound2-dev >/dev/null
    git config --global --add safe.directory /src
    scripts/build-release.sh $name
    chown -R $(id -u):$(id -g) dist
  "
sha256sum dist/*.tar.gz
