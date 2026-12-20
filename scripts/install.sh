#!/usr/bin/env bash
# BlackBox — hardened Linux installer for `blackboxd`
# Defaults to system-wide VPS/VM install (`--user` is opt-in unprivileged mode).

set -euo pipefail

REPO="${BLACKBOX_REPO:-GdCastellano/blackbox}"
MCP_PORT="${BLACKBOX_MCP_PORT:-47821}"
MODE="system"
FROM_SOURCE=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: install.sh [OPTIONS]

Install the headless `blackboxd` Linux telemetry daemon and systemd unit.

Options:
  --system        Install system-wide (/usr/local/bin + /etc/systemd/system/blackboxd.service) [default]
  --user          Opt-in unprivileged install (~/.local/bin + systemd --user, no sudo)
  --from-source   Build `blackboxd` locally via `cargo build --release` instead of downloading a release tarball
  --dry-run       Print planned actions without modifying the system
  -h, --help      Show this help message and exit

Environment overrides:
  BLACKBOX_REPO         GitHub owner/repo (default: GdCastellano/blackbox)
  BLACKBOX_MCP_PORT     Loopback MCP port (default: 47821)
  BLACKBOX_INSTALL_DIR  Override binary install directory
  BLACKBOX_DATA_DIR     Override SQLite data directory
EOF
}

while (( $# > 0 )); do
  case "$1" in
    --user) MODE="user" ;;
    --system) MODE="system" ;;
    --from-source) FROM_SOURCE=1 ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown option '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64)  TARGET="x86_64-unknown-linux-gnu" ;;
  aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
  *)
    echo "Error: unsupported Linux architecture '$ARCH'" >&2
    exit 1
    ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ "$MODE" == "user" ]]; then
  INSTALL_DIR="${BLACKBOX_INSTALL_DIR:-$HOME/.local/bin}"
  DATA_DIR="${BLACKBOX_DATA_DIR:-$HOME/.local/share/blackbox}"
  UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
  UNIT_SRC="$REPO_ROOT/blackboxd/blackboxd-user.service"
  UNIT_DEST="$UNIT_DIR/blackboxd.service"
else
  INSTALL_DIR="${BLACKBOX_INSTALL_DIR:-/usr/local/bin}"
  DATA_DIR="${BLACKBOX_DATA_DIR:-/var/lib/blackbox}"
  UNIT_DIR="/etc/systemd/system"
  UNIT_SRC="$REPO_ROOT/blackboxd/blackboxd.service"
  UNIT_DEST="$UNIT_DIR/blackboxd.service"
fi

TARBALL="blackboxd-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/latest/download"
TARBALL_URL="${BASE_URL}/${TARBALL}"
SUMS_URL="${BASE_URL}/SHA256SUMS"

run_cmd() {
  if (( DRY_RUN == 1 )); then
    printf '[dry-run]'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

echo "BlackBox Linux installer"
echo "  mode:        $MODE"
echo "  target:      $TARGET"
echo "  source:      $( (( FROM_SOURCE == 1 )) && echo "local cargo build" || echo "$TARBALL_URL" )"
echo "  install_dir: $INSTALL_DIR"
echo "  data_dir:    $DATA_DIR"
echo "  unit:        $UNIT_DEST"
echo "  mcp_port:    $MCP_PORT"

if (( DRY_RUN == 1 )); then
  if (( FROM_SOURCE == 1 )); then
    run_cmd cargo build --release --manifest-path "$REPO_ROOT/blackboxd/Cargo.toml"
    run_cmd install -Dm755 "$REPO_ROOT/blackboxd/target/release/blackboxd" "$INSTALL_DIR/blackboxd"
  else
    run_cmd curl -fsSL "$TARBALL_URL" -o "/tmp/$TARBALL"
    run_cmd curl -fsSL "$SUMS_URL" -o "/tmp/SHA256SUMS"
    echo "[dry-run] verify sha256sum -c for $TARBALL"
    run_cmd tar -xzf "/tmp/$TARBALL" -C "$INSTALL_DIR" blackboxd
  fi
  run_cmd mkdir -p "$DATA_DIR" "$UNIT_DIR"
  run_cmd install -Dm644 "$UNIT_SRC" "$UNIT_DEST"
  if [[ "$MODE" == "user" ]]; then
    run_cmd systemctl --user daemon-reload
    run_cmd systemctl --user enable --now blackboxd.service
    echo "Tip: for headless hosts, run 'loginctl enable-linger ${USER:-$(id -un)}' so the user service starts at boot."
  else
    run_cmd systemctl daemon-reload
    run_cmd systemctl enable --now blackboxd.service
  fi
  exit 0
fi

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

if (( FROM_SOURCE == 1 )); then
  if ! command -v cargo >/dev/null 2>&1; then
    echo "Error: cargo not found on PATH; install Rust or download a release binary." >&2
    exit 1
  fi
  if [[ ! -f "$REPO_ROOT/blackboxd/Cargo.toml" ]]; then
    echo "Error: $REPO_ROOT/blackboxd/Cargo.toml not found; run --from-source from a git checkout." >&2
    exit 1
  fi
  cargo build --release --manifest-path "$REPO_ROOT/blackboxd/Cargo.toml"
  BIN_SRC="$REPO_ROOT/blackboxd/target/release/blackboxd"
else
  if ! command -v curl >/dev/null 2>&1 || ! command -v sha256sum >/dev/null 2>&1; then
    echo "Error: curl and sha256sum are required for release download mode." >&2
    exit 1
  fi
  if ! curl -fsSL "$TARBALL_URL" -o "$TMPDIR/$TARBALL" || ! curl -fsSL "$SUMS_URL" -o "$TMPDIR/SHA256SUMS"; then
    echo "Error: failed to download $TARBALL or SHA256SUMS from $BASE_URL." >&2
    echo "If no prebuilt Linux release asset is published yet, rerun with --from-source." >&2
    exit 1
  fi
  (
    cd "$TMPDIR"
    grep -E "  ${TARBALL}\$| \*${TARBALL}\$" SHA256SUMS > SHA256SUMS.target || {
      echo "Error: ${TARBALL} missing from SHA256SUMS." >&2
      exit 1
    }
    sha256sum -c SHA256SUMS.target
  )
  tar -xzf "$TMPDIR/$TARBALL" -C "$TMPDIR" blackboxd
  BIN_SRC="$TMPDIR/blackboxd"
fi

if [[ "$MODE" == "system" && "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "Error: --system requires root privileges (run with sudo or use --user for an unprivileged install)." >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR" "$DATA_DIR" "$UNIT_DIR"
install -m 755 "$BIN_SRC" "$INSTALL_DIR/blackboxd"

if [[ -f "$UNIT_SRC" ]]; then
  install -m 644 "$UNIT_SRC" "$UNIT_DEST"
else
  echo "Warning: systemd unit template not found at $UNIT_SRC; skipped unit install." >&2
fi

if command -v systemctl >/dev/null 2>&1 && [[ -f "$UNIT_DEST" ]]; then
  if [[ "$MODE" == "user" ]]; then
    systemctl --user daemon-reload
    systemctl --user enable --now blackboxd.service
    echo "Tip: for headless hosts, run 'loginctl enable-linger ${USER:-$(id -un)}' so the user service starts at boot."
  else
    systemctl daemon-reload
    systemctl enable --now blackboxd.service
  fi
fi

echo "Installed blackboxd to $INSTALL_DIR/blackboxd (MCP: http://127.0.0.1:${MCP_PORT}/mcp)"
