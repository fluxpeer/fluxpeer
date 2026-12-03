#!/bin/sh
# Fluxpeer one-line installer for Linux & macOS.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/fluxpeer/fluxpeer/main/scripts/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/fluxpeer/fluxpeer/main/scripts/install.sh | sudo sh -s -- --join "fp://join/..."
#
# Options:
#   --channel <beta|stable>  Release channel (default: beta)
#   --version <vX.Y.Z>       Install a specific tag instead of latest from manifest
#   --dir <path>             Install directory (default: /usr/local/bin if root, else ~/.local/bin)
#   --service                Install and enable systemd (Linux) or launchd (macOS) daemon
#   --join <token>           Enroll with an invite token (fp://join/...) and start service
#   --name <label>           Device name when used with --join
#   --uninstall              Stop/remove system service and delete the fluxpeer binary
#   --purge                  With --uninstall, also delete /etc/fluxpeer and local cache
#   --dry-run                Resolve target/URL/SHA256 and exit without modifying disk
#   -h, --help               Show this help

set -eu

MANIFEST_URL="${FLUXPEER_MANIFEST_URL:-https://raw.githubusercontent.com/fluxpeer/fluxpeer/next/releases.json}"
REPO="${FLUXPEER_REPO:-fluxpeer/fluxpeer}"
CHANNEL="${FLUXPEER_CHANNEL:-beta}"
VERSION=""
INSTALL_DIR=""
INSTALL_SERVICE=0
JOIN_TOKEN=""
DEVICE_NAME=""
UNINSTALL=0
PURGE=0
DRY_RUN=0

log()  { printf '[fluxpeer] %s\n' "$*"; }
warn() { printf '[fluxpeer] WARN: %s\n' "$*" >&2; }
die()  { printf '[fluxpeer] ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --channel)  CHANNEL="${2:?--channel requires a value}"; shift 2 ;;
    --version)  VERSION="${2:?--version requires a value}"; shift 2 ;;
    --dir)      INSTALL_DIR="${2:?--dir requires a value}"; shift 2 ;;
    --service)  INSTALL_SERVICE=1; shift ;;
    --join)      JOIN_TOKEN="${2:?--join requires a value}"; INSTALL_SERVICE=1; shift 2 ;;
    --name)      DEVICE_NAME="${2:?--name requires a value}"; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    --purge)     PURGE=1; shift ;;
    --dry-run)   DRY_RUN=1; shift ;;
    -h|--help)  usage ;;
    *)          die "Unknown option: $1 (try --help)" ;;
  esac
done

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Linux)
      case "$arch" in
        x86_64|amd64)   printf 'x86_64-unknown-linux-musl' ;;
        aarch64|arm64)  printf 'aarch64-unknown-linux-musl' ;;
        *)              die "Unsupported Linux architecture: $arch" ;;
      esac
      ;;
    Darwin)
      case "$arch" in
        arm64|aarch64)  printf 'aarch64-apple-darwin' ;;
        x86_64)         printf 'x86_64-apple-darwin' ;;
        *)              die "Unsupported macOS architecture: $arch" ;;
      esac
      ;;
    *)
      die "Unsupported OS: $os (for Windows, use install.ps1)"
      ;;
  esac
}

fetch() {
  url="$1"
  out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 --connect-timeout 10 -o "$out" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$out" "$url"
  else
    die "Neither curl nor wget is installed"
  fi
}

sha256_file() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$file" | awk '{print $NF}'
  else
    die "No SHA256 tool found (install sha256sum, shasum, or openssl)"
  fi
}

# Parse url & sha256 for (channel, target) from releases.json without requiring jq.
parse_manifest() {
  manifest="$1"
  channel="$2"
  target="$3"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$manifest" "$channel" "$target" << 'PY'
import json, sys
data = json.load(open(sys.argv[1]))
ch = sys.argv[2]
target = sys.argv[3]
channels = data.get("channels", {})
entry = channels.get(ch) or channels.get("stable") or channels.get("beta")
if not entry or "cli" not in entry:
    sys.exit("No cli release found in manifest")
cli = entry["cli"]
asset = cli.get("assets", {}).get(target)
if not asset:
    sys.exit(f"No asset for target {target}")
print(cli["tag"])
print(asset["url"])
print(asset["sha256"])
PY
  elif command -v jq >/dev/null 2>&1; then
    jq -r --arg ch "$channel" --arg t "$target" '
      (.channels[$ch] // .channels.stable // .channels.beta).cli as $c |
      $c.tag, $c.assets[$t].url, $c.assets[$t].sha256
    ' "$manifest"
  else
    # Pure POSIX awk fallback for minimal containers without python3 or jq
    awk -v target="\"$target\"" '
      $0 ~ target { in_t = 1; next }
      in_t && /"url"/ {
        gsub(/.*"url"[[:space:]]*:[[:space:]]*"/, ""); gsub(/".*/, ""); url = $0
      }
      in_t && /"sha256"/ {
        gsub(/.*"sha256"[[:space:]]*:[[:space:]]*"/, ""); gsub(/".*/, ""); sha = $0
        in_t = 0
      }
      /"tag"/ && tag == "" {
        gsub(/.*"tag"[[:space:]]*:[[:space:]]*"/, ""); gsub(/".*/, ""); tag = $0
      }
      END {
        if (url == "" || sha == "") exit 1
        print tag; print url; print sha
      }
    ' "$manifest"
  fi
}

if [ "$UNINSTALL" -eq 1 ]; then
  log "Uninstalling fluxpeer..."
  if [ "$(uname -s)" = "Linux" ] && command -v systemctl >/dev/null 2>&1 && [ -f /etc/systemd/system/fluxpeer.service ]; then
    [ "$DRY_RUN" -eq 1 ] && log "[dry-run] systemctl disable --now fluxpeer.service && rm /etc/systemd/system/fluxpeer.service" || {
      systemctl disable --now fluxpeer.service 2>/dev/null || true
      rm -f /etc/systemd/system/fluxpeer.service
      systemctl daemon-reload 2>/dev/null || true
      log "Removed systemd service fluxpeer.service"
    }
  elif [ "$(uname -s)" = "Darwin" ] && [ -f /Library/LaunchDaemons/org.fluxpeer.daemon.plist ]; then
    [ "$DRY_RUN" -eq 1 ] && log "[dry-run] launchctl bootout system/org.fluxpeer.daemon && rm /Library/LaunchDaemons/org.fluxpeer.daemon.plist" || {
      launchctl bootout system/org.fluxpeer.daemon 2>/dev/null || true
      rm -f /Library/LaunchDaemons/org.fluxpeer.daemon.plist
      log "Removed launchd service org.fluxpeer.daemon"
    }
  fi

  for candidate in "${INSTALL_DIR}/fluxpeer" /usr/local/bin/fluxpeer /usr/bin/fluxpeer "${HOME}/.local/bin/fluxpeer"; do
    if [ -n "$candidate" ] && [ -f "$candidate" ]; then
      if [ "$DRY_RUN" -eq 1 ]; then
        log "[dry-run] rm -f $candidate"
      else
        rm -f "$candidate" && log "Removed $candidate"
      fi
    fi
  done

  if [ "$PURGE" -eq 1 ]; then
    for d in /etc/fluxpeer /tmp/fluxpeer "${XDG_CACHE_HOME:-${HOME}/.cache}/fluxpeer"; do
      if [ -e "$d" ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
          log "[dry-run] rm -rf $d"
        else
          rm -rf "$d" && log "Purged $d"
        fi
      fi
    done
  else
    [ -d /etc/fluxpeer ] && log "Preserved /etc/fluxpeer (re-run with --purge to delete configs and keys)"
  fi
  log "Uninstall complete."
  exit 0
fi

TARGET="$(detect_target)"
if [ -z "$INSTALL_DIR" ]; then
  if [ "$(id -u)" -eq 0 ] || [ -w /usr/local/bin ]; then
    INSTALL_DIR="/usr/local/bin"
  else
    INSTALL_DIR="${HOME}/.local/bin"
  fi
fi

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT

if [ -n "$VERSION" ]; then
  TAG="$VERSION"
  case "$TAG" in v*) ;; *) TAG="v$TAG" ;; esac
  ARCHIVE="fluxpeer-${TAG}-${TARGET}.tar.gz"
  ASSET_URL="https://github.com/${REPO}/releases/download/${TAG}/${ARCHIVE}"
  SUMS_URL="https://github.com/${REPO}/releases/download/${TAG}/SHA256SUMS.txt"
  log "Fetching SHA256SUMS for ${TAG}..."
  fetch "$SUMS_URL" "${TMPDIR_WORK}/SHA256SUMS.txt"
  EXPECTED_SHA="$(awk -v f="$ARCHIVE" '$2 == f || $2 == "*"f {print $1}' "${TMPDIR_WORK}/SHA256SUMS.txt")"
  [ -n "$EXPECTED_SHA" ] || die "Could not find ${ARCHIVE} in SHA256SUMS.txt"
else
  log "Checking release manifest (${CHANNEL})..."
  fetch "$MANIFEST_URL" "${TMPDIR_WORK}/releases.json"
  PARSED="$(parse_manifest "${TMPDIR_WORK}/releases.json" "$CHANNEL" "$TARGET")" || die "Failed to parse manifest for ${TARGET}"
  TAG="$(printf '%s\n' "$PARSED" | sed -n '1p')"
  ASSET_URL="$(printf '%s\n' "$PARSED" | sed -n '2p')"
  EXPECTED_SHA="$(printf '%s\n' "$PARSED" | sed -n '3p')"
fi

if [ "$DRY_RUN" -eq 1 ]; then
  log "Dry run:"
  printf '  target:      %s\n' "$TARGET"
  printf '  tag:         %s\n' "$TAG"
  printf '  url:         %s\n' "$ASSET_URL"
  printf '  sha256:      %s\n' "$EXPECTED_SHA"
  printf '  install_dir: %s\n' "$INSTALL_DIR"
  exit 0
fi

ARCHIVE_PATH="${TMPDIR_WORK}/fluxpeer.tar.gz"
log "Downloading fluxpeer ${TAG} (${TARGET})..."
fetch "$ASSET_URL" "$ARCHIVE_PATH"

ACTUAL_SHA="$(sha256_file "$ARCHIVE_PATH")"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  die "SHA256 mismatch! expected=${EXPECTED_SHA} actual=${ACTUAL_SHA}"
fi
log "SHA256 verified (${ACTUAL_SHA})"

tar -xzf "$ARCHIVE_PATH" -C "$TMPDIR_WORK"
BIN_SRC="$(find "$TMPDIR_WORK" -maxdepth 2 -type f -name fluxpeer | head -n 1)"
[ -n "$BIN_SRC" ] || die "Extracted archive did not contain fluxpeer binary"

mkdir -p "$INSTALL_DIR"
chmod +x "$BIN_SRC"
mv "$BIN_SRC" "${INSTALL_DIR}/fluxpeer.tmp"
mv "${INSTALL_DIR}/fluxpeer.tmp" "${INSTALL_DIR}/fluxpeer"
log "Installed ${INSTALL_DIR}/fluxpeer ($("${INSTALL_DIR}/fluxpeer" --version 2>/dev/null || echo "$TAG"))"

install_systemd_service() {
  cat > /etc/systemd/system/fluxpeer.service << EOF
[Unit]
Description=Fluxpeer Mesh VPN Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${INSTALL_DIR}/fluxpeer up --config-dir /etc/fluxpeer
Restart=always
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now fluxpeer.service
  log "systemd service fluxpeer.service enabled and started"
}

install_launchd_service() {
  cat > /Library/LaunchDaemons/org.fluxpeer.daemon.plist << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>org.fluxpeer.daemon</string>
  <key>ProgramArguments</key>
  <array>
    <string>${INSTALL_DIR}/fluxpeer</string>
    <string>up</string>
    <string>--config-dir</string>
    <string>/etc/fluxpeer</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>/var/log/fluxpeer-daemon.log</string>
  <key>StandardErrorPath</key>
  <string>/var/log/fluxpeer-daemon.log</string>
</dict>
</plist>
EOF
  chmod 644 /Library/LaunchDaemons/org.fluxpeer.daemon.plist
  launchctl bootout system/org.fluxpeer.daemon 2>/dev/null || true
  launchctl bootstrap system /Library/LaunchDaemons/org.fluxpeer.daemon.plist
  log "launchd service org.fluxpeer.daemon loaded and started"
}

if [ -n "$JOIN_TOKEN" ]; then
  mkdir -p /etc/fluxpeer
  log "Joining mesh network..."
  if [ -n "$DEVICE_NAME" ]; then
    "${INSTALL_DIR}/fluxpeer" join "$JOIN_TOKEN" --name "$DEVICE_NAME" --out /etc/fluxpeer/node.json --no-run
  else
    "${INSTALL_DIR}/fluxpeer" join "$JOIN_TOKEN" --out /etc/fluxpeer/node.json --no-run
  fi
fi

if [ "$INSTALL_SERVICE" -eq 1 ]; then
  if [ "$(id -u)" -ne 0 ]; then
    warn "Skipping system service installation (re-run with sudo to install systemd/launchd service)"
  elif [ "$(uname -s)" = "Linux" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    install_systemd_service
  elif [ "$(uname -s)" = "Darwin" ]; then
    install_launchd_service
  else
    warn "No supported init system detected; run '${INSTALL_DIR}/fluxpeer up' manually"
  fi
fi

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *) warn "${INSTALL_DIR} is not in your PATH. Add: export PATH=\"${INSTALL_DIR}:\$PATH\"" ;;
esac

log "Done! Run 'fluxpeer show' to inspect tunnel status, or 'fluxpeer update' to upgrade."
