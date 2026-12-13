#!/usr/bin/env bash
# Install a Wasmtime release binary into runtimes/wasmtime-<VER>/out/.
# Usage: fetch_wasmtime.sh [VERSION]   (or WASMTIME_VERSION=<VER> fetch_wasmtime.sh)
# Default VERSION is 45.0.0 (current paper pin); e.g. 45.0.0, 49.0.7, 51.0.1.
# Binary is gitignored; version.txt stays in-tree as the pin proof.
set -euo pipefail

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  echo "Usage: $(basename "$0") [VERSION]"
  echo "  VERSION defaults to \$WASMTIME_VERSION or 45.0.0 (e.g. 45.0.0, 49.0.7, 51.0.1)."
  exit 0
fi

PAPER="$(cd "$(dirname "$0")/.." && pwd)"
RAW_VER="${1:-${WASMTIME_VERSION:-45.0.0}}"
VER="${RAW_VER#v}"
DEST="$PAPER/runtimes/wasmtime-${VER}/out"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="x86_64" ;;
  aarch64|arm64) ARCH="aarch64" ;;
esac
URL="https://github.com/bytecodealliance/wasmtime/releases/download/v${VER}/wasmtime-v${VER}-${ARCH}-linux.tar.xz"

mkdir -p "$DEST"
if [[ -x "$DEST/wasmtime" ]]; then
  echo "already present: $DEST/wasmtime ($("$DEST/wasmtime" --version | head -1))"
  exit 0
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
echo "fetch $URL"
curl -fsSL -o "$tmp/wasmtime.tar.xz" "$URL"
tar -C "$tmp" -xf "$tmp/wasmtime.tar.xz"
src="$(find "$tmp" -type f -name wasmtime | head -1)"
cp "$src" "$DEST/wasmtime"
chmod +x "$DEST/wasmtime"
"$DEST/wasmtime" --version
echo "export WASMTIME=$DEST/wasmtime"
