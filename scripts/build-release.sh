#!/usr/bin/env bash
# Builds the release binaries the same way every time, so anyone can rebuild them and get the
# same bytes. Usage: scripts/build-release.sh <platform name, e.g. linux-x86_64>
# Set CARGO_BUILD_TARGET to cross-compile (the macOS Intel build does).
set -euo pipefail

name="${1:?usage: scripts/build-release.sh <platform name>}"
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
export CARGO_INCREMENTAL=0
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target}"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"

remap="--remap-path-prefix=$root=/build --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$CARGO_TARGET_DIR=/target"
prefix_map="-ffile-prefix-map=$root=/build -ffile-prefix-map=$cargo_home=/cargo -ffile-prefix-map=$CARGO_TARGET_DIR=/target"
case "$name" in
  linux-*)
    export RUSTFLAGS="$remap -C link-arg=-Wl,--build-id=none"
    export CFLAGS="$prefix_map" CXXFLAGS="$prefix_map"
    ;;
  macos-*)
    export RUSTFLAGS="$remap"
    export CFLAGS="$prefix_map" CXXFLAGS="$prefix_map"
    ;;
  *)
    export RUSTFLAGS="$remap"
    ;;
esac

cargo build --release --locked -p dlm -p dlm-relay

version="$(git describe --tags --always)"
dir="dlm-$version-$name"
ext=""
[[ "$name" == windows-* ]] && ext=".exe"
rm -rf "dist/$dir"
mkdir -p "dist/$dir"
bin="$CARGO_TARGET_DIR/${CARGO_BUILD_TARGET:+$CARGO_BUILD_TARGET/}release"
cp "$bin/dlm$ext" "$bin/dlm-relay$ext" README.md LICENSE "dist/$dir/"

if [[ "$name" == windows-* ]]; then
  (cd dist && 7z a -tzip -mtc=off "$dir.zip" "$dir" >/dev/null)
  echo "dist/$dir.zip"
else
  touch -d "@$SOURCE_DATE_EPOCH" "dist/$dir" "dist/$dir"/* 2>/dev/null || true
  tar_cmd="$(command -v gtar || command -v tar)"
  "$tar_cmd" --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
    -C dist -cf - "$dir" | gzip -n -9 > "dist/$dir.tar.gz"
  echo "dist/$dir.tar.gz"
fi
