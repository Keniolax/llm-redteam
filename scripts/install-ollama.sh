#!/usr/bin/env bash
# Install a pinned Ollama release for linux-amd64 and check its sha256 before use.
set -euo pipefail
VERSION=v0.40.13
SHA256=c9490e0f520be21271d969e6703f012268b1d39f8b70dd58854e5bfef7a75bb6
DEST=${OLLAMA_HOME_DIR:-$HOME/.local/ollama}
TARBALL=${OLLAMA_TARBALL:-$HOME/.cache/ollama-$VERSION-linux-amd64.tar.zst}

mkdir -p "$(dirname "$TARBALL")" "$DEST"
if [ ! -f "$TARBALL" ]; then
  curl -fsSL -o "$TARBALL" "https://github.com/ollama/ollama/releases/download/$VERSION/ollama-linux-amd64.tar.zst"
fi
echo "$SHA256  $TARBALL" | sha256sum -c -
tar --zstd -xf "$TARBALL" -C "$DEST"
"$DEST/bin/ollama" --version || true
