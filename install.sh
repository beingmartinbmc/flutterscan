#!/usr/bin/env bash
# install.sh — Install flutterscan for the current OS/arch
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/scapia-oss/flutterscan/master/install.sh | bash
#
# Options (env vars):
#   VERSION      Specific release tag to install (default: latest)
#   INSTALL_DIR  Where to put the binary (default: ~/.local/bin)
#
# Requirements:
#   - curl, uname

set -euo pipefail

REPO="scapia-oss/flutterscan"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${VERSION:-}"

# Detect OS
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$OS" in
  linux)  GOOS="linux" ;;
  darwin) GOOS="darwin" ;;
  msys*|mingw*|cygwin*) GOOS="windows" ;;
  *)
    echo "Unsupported OS: $OS" >&2
    exit 1
    ;;
esac

# Detect architecture
ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64)  GOARCH="amd64" ;;
  arm64|aarch64) GOARCH="arm64" ;;
  *)
    echo "Unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

# Compose asset name
if [ "$GOOS" = "windows" ]; then
  ASSET="flutterscan-${GOOS}-${GOARCH}.exe"
  BINARY_NAME="flutterscan.exe"
else
  ASSET="flutterscan-${GOOS}-${GOARCH}"
  BINARY_NAME="flutterscan"
fi

# Resolve version
if [ -z "$VERSION" ]; then
  echo "Fetching latest release..."
  VERSION=$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
    | grep '"tag_name"' \
    | sed -E 's/.*"tag_name": *"([^"]+)".*/\1/')
  if [ -z "$VERSION" ]; then
    echo "Error: could not determine latest release from https://github.com/${REPO}/releases" >&2
    exit 1
  fi
fi

echo "Installing flutterscan $VERSION ($GOOS/$GOARCH) to $INSTALL_DIR..."

# Create install dir if it doesn't exist
mkdir -p "$INSTALL_DIR"

# Download from GitHub Releases
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

DOWNLOAD_URL="https://github.com/${REPO}/releases/download/${VERSION}/${ASSET}"

curl -fsSL "$DOWNLOAD_URL" -o "${TMP_DIR}/${BINARY_NAME}"
chmod +x "${TMP_DIR}/${BINARY_NAME}"
mv "${TMP_DIR}/${BINARY_NAME}" "${INSTALL_DIR}/${BINARY_NAME}"

echo "Installed: ${INSTALL_DIR}/${BINARY_NAME}"

# Add INSTALL_DIR to PATH if it isn't already there
add_to_path() {
  local rc_file="$1"
  local line='export PATH="$HOME/.local/bin:$PATH"'

  if grep -qF '.local/bin' "$rc_file" 2>/dev/null; then
    return
  fi

  printf '\n# Added by flutterscan installer\n%s\n' "$line" >> "$rc_file"
  echo "  → Added to PATH in $rc_file"
  echo "  → Run: source $rc_file"
}

if [[ ":$PATH:" != *":${INSTALL_DIR}:"* ]]; then
  echo ""
  echo "$INSTALL_DIR is not in your PATH. Adding it..."

  case "${SHELL:-}" in
    */zsh)
      add_to_path "$HOME/.zshrc"
      ;;
    */bash)
      if [ "$GOOS" = "darwin" ]; then
        add_to_path "$HOME/.bash_profile"
      else
        add_to_path "$HOME/.bashrc"
      fi
      ;;
    */fish)
      local fish_cfg="$HOME/.config/fish/config.fish"
      mkdir -p "$(dirname "$fish_cfg")"
      if ! grep -qF '.local/bin' "$fish_cfg" 2>/dev/null; then
        printf '\n# Added by flutterscan installer\nfish_add_path %s\n' "$INSTALL_DIR" >> "$fish_cfg"
        echo "  → Added to PATH in $fish_cfg"
      fi
      ;;
    *)
      add_to_path "$HOME/.profile"
      ;;
  esac
fi

echo ""
"${INSTALL_DIR}/${BINARY_NAME}" --version

# Install opengrep if not already present
echo ""
if command -v opengrep &>/dev/null; then
  echo "opengrep already installed: $(command -v opengrep)"
else
  echo "Installing opengrep (required by flutterscan)..."
  curl -fsSL https://raw.githubusercontent.com/opengrep/opengrep/main/install.sh | bash
fi
