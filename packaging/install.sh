#!/usr/bin/env bash
set -euo pipefail

# Verified installer for kista (checks SHA-256 against release SHA256SUMS).
VERSION="${KISTA_VERSION:-3.3.0}"
PREFIX="${KISTA_PREFIX:-$HOME/.local}"
ARCH="$(uname -m)"
OS="$(uname -s)"

if [[ "$OS" != "Linux" ]]; then
  echo "error: unsupported OS '$OS' (kista targets Linux)" >&2
  exit 1
fi
if [[ "$ARCH" != "x86_64" ]]; then
  echo "error: unsupported arch '$ARCH' (prebuilt static archive is x86_64-unknown-linux-musl)" >&2
  exit 1
fi

ARCHIVE="kista-v${VERSION}-x86_64-unknown-linux-musl.tar.gz"
BASE_URL="https://github.com/qira-dev/kista/releases/download/v${VERSION}"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

echo "Downloading ${ARCHIVE} and SHA256SUMS..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMPDIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${TMPDIR}/SHA256SUMS"

(
  cd "$TMPDIR"
  grep " ${ARCHIVE}$" SHA256SUMS | sha256sum -c -
)

tar -xzf "${TMPDIR}/${ARCHIVE}" -C "$TMPDIR"
SRC="${TMPDIR}/kista-v${VERSION}-x86_64-unknown-linux-musl"

install -Dm755 "${SRC}/kista" "${PREFIX}/bin/kista"
install -Dm644 "${SRC}/completions/kista.bash" "${PREFIX}/share/bash-completion/completions/kista"
install -Dm644 "${SRC}/completions/kista.zsh" "${PREFIX}/share/zsh/site-functions/_kista"
install -Dm644 "${SRC}/completions/kista.fish" "${PREFIX}/share/fish/vendor_completions.d/kista.fish"

echo "Installed kista v${VERSION} to ${PREFIX}/bin/kista"
