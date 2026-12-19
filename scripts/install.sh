#!/usr/bin/env bash
# BlackBox — Linux / VPS one-line installer (bash)
# Usage (after publishing a Linux daemon release):
#   curl -fsSL https://raw.githubusercontent.com/<OWNER>/blackbox/main/scripts/install.sh | bash
#
# Notes:
#   The current codebase targets Windows (Tauri v2 desktop + PDH/WMI).
#   This script prepares the standard Linux/VPS install layout (binary,
#   systemd user/system service, and MCP snippets) for the headless `blackboxd`
#   collector release when published to GitHub Releases.

set -euo pipefail

REPO="${BLACKBOX_REPO:-gabrielinnovares/blackbox}"
MCP_PORT="${BLACKBOX_MCP_PORT:-47821}"
INSTALL_DIR="${BLACKBOX_INSTALL_DIR:-/usr/local/bin}"
DATA_DIR="${BLACKBOX_DATA_DIR:-$HOME/.local/share/blackbox}"

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) TARGET="x86_64-unknown-linux-gnu" ;;
  aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
  *)
    echo "Unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

printf "\n  BlackBox Flight Recorder — Linux / VPS Installer (%s)\n\n" "$TARGET"
mkdir -p "$DATA_DIR"

if [ "$REPO" = "OWNER/blackbox" ]; then
  echo "  [info] Set BLACKBOX_REPO=your-user/blackbox once your Linux release is published."
  echo "  [info] Data directory prepared at: $DATA_DIR"
  echo "  [info] Planned headless MCP endpoint: http://127.0.0.1:${MCP_PORT}/mcp"
else
  URL="https://github.com/${REPO}/releases/latest/download/blackboxd-${TARGET}.tar.gz"
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  echo "  -> Downloading $URL..."
  curl -fsSL "$URL" | tar -xz -C "$TMP"
  if [ -w "$INSTALL_DIR" ]; then
    install -m 0755 "$TMP/blackboxd" "$INSTALL_DIR/blackboxd"
  else
    sudo install -m 0755 "$TMP/blackboxd" "$INSTALL_DIR/blackboxd"
  fi
  echo "  -> Installed blackboxd to $INSTALL_DIR/blackboxd"
fi

cat <<EOF

  Connect any AI agent over local MCP (loopback only):
    URL:         http://127.0.0.1:${MCP_PORT}/mcp
    Claude Code: claude mcp add --transport http blackbox http://127.0.0.1:${MCP_PORT}/mcp
    Codex:       [mcp_servers.blackbox] / url = "http://127.0.0.1:${MCP_PORT}/mcp"
    Hermes:      mcp_servers.blackbox.url: http://127.0.0.1:${MCP_PORT}/mcp
    Gemini:      {"mcpServers":{"blackbox":{"httpUrl":"http://127.0.0.1:${MCP_PORT}/mcp"}}}

  Note: On a remote VPS, keep MCP bound to 127.0.0.1 and reach it via SSH tunnel:
    ssh -L ${MCP_PORT}:127.0.0.1:${MCP_PORT} user@your-vps

EOF
