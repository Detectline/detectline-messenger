#!/bin/sh
# Installs dlm and dlm-relay from the latest release, after checking them against SHA256SUMS.
#
#   curl -fsSL https://raw.githubusercontent.com/Detectline/detectline-messenger/main/install.sh | sh
#
# DLM_VERSION=v0.2.0 picks a release, DLM_INSTALL_DIR picks the folder (default ~/.local/bin).
set -eu

repo="Detectline/detectline-messenger"
dir="${DLM_INSTALL_DIR:-$HOME/.local/bin}"

fail() {
  echo "dlm install: $*" >&2
  exit 1
}

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=macos ;;
  *) fail "this script supports Linux and macOS. On Windows, use install.ps1." ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=x86_64 ;;
  aarch64 | arm64) arch=$([ "$os" = macos ] && echo arm64 || echo aarch64) ;;
  *) fail "there's no release build for $(uname -m). Build from source: cargo install --git https://github.com/$repo --locked dlm" ;;
esac

if command -v curl >/dev/null 2>&1; then
  get() { curl -fsSL "$1"; }
elif command -v wget >/dev/null 2>&1; then
  get() { wget -qO- "$1"; }
else
  fail "curl or wget is needed"
fi
if command -v sha256sum >/dev/null 2>&1; then
  sha() { sha256sum "$1" | cut -d' ' -f1; }
else
  sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
fi

version="${DLM_VERSION:-}"
if [ -z "$version" ]; then
  version=$(get "https://api.github.com/repos/$repo/releases/latest" |
    sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1)
  [ -n "$version" ] || fail "couldn't find the latest release"
fi

name="dlm-$version-$os-$arch"
url="https://github.com/$repo/releases/download/$version"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "Downloading Detectline Messenger $version for $os-$arch"
get "$url/$name.tar.gz" >"$tmp/$name.tar.gz" || fail "download failed: $url/$name.tar.gz"
get "$url/SHA256SUMS" >"$tmp/SHA256SUMS" || fail "download failed: $url/SHA256SUMS"

expected=$(grep " $name.tar.gz\$" "$tmp/SHA256SUMS" | cut -d' ' -f1)
[ -n "$expected" ] || fail "$name.tar.gz isn't listed in SHA256SUMS"
[ "$(sha "$tmp/$name.tar.gz")" = "$expected" ] || fail "checksum mismatch, nothing was installed"

tar -xzf "$tmp/$name.tar.gz" -C "$tmp"
mkdir -p "$dir"
for bin in dlm dlm-relay; do
  install -m 755 "$tmp/$name/$bin" "$dir/$bin"
done
echo "Installed dlm and dlm-relay to $dir"

case ":$PATH:" in
  *":$dir:"*) ;;
  *) echo "Add it to your PATH: export PATH=\"$dir:\$PATH\"" ;;
esac
if [ "$os" = linux ] && ! ldconfig -p 2>/dev/null | grep -q libasound.so.2; then
  echo "Voice messages and calls need ALSA: sudo apt install libasound2 (or your distro's equivalent)"
fi
echo "Start it with: dlm --relay <relay address>"
