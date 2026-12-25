#!/usr/bin/env bash
# dnspanel one-go installer: download the latest GitHub release, verify its
# SHA-256, and install/upgrade everything (DNSTT + Slipstream + SSH panel).
#
#   curl -fsSL https://raw.githubusercontent.com/SomeBytee/dnspanel/main/get.sh | sudo bash -s -- example.com 203.0.113.7
#   curl -fsSL https://raw.githubusercontent.com/SomeBytee/dnspanel/main/get.sh | sudo bash
#       (no args: prompts for domain, auto-detects public IP)
#
# Options:
#   --version vX.Y.Z   pin a release (default: latest stable)
#   --yes              non-interactive (domain/IP from args or env)
#   --uninstall        uninstall dnspanel (add --purge to delete config/keys)
#   --dry-run          download + verify + extract only, do not install
# Environment: DNSPANEL_DOMAIN, DNSPANEL_IP, DNSPANEL_VERSION,
#              DNSPANEL_RELEASE_BASE (mirror base URL; assets are fetched
#              from $DNSPANEL_RELEASE_BASE/<tag>/<asset>)
#
# Re-running is an upgrade: config, keys, accounts and password are kept.
# It never stops/kills/reconfigures other programs (v2ray panels etc.);
# dnspanel auto-picks free ports for itself if defaults are taken.
set -euo pipefail

REPO="SomeBytee/dnspanel"
DOMAIN="${DNSPANEL_DOMAIN:-}"
PUBIP="${DNSPANEL_IP:-}"
VERSION="${DNSPANEL_VERSION:-}"
YES=0
UNINSTALL=0
PURGE=0
DRY_RUN=0
POS=()

usage() {
  cat <<'EOF'
Usage:
  curl -fsSL https://raw.githubusercontent.com/SomeBytee/dnspanel/main/get.sh | sudo bash -s -- <domain> <vps-ip>
  curl -fsSL https://raw.githubusercontent.com/SomeBytee/dnspanel/main/get.sh | sudo bash   # prompts

Options: --version vX.Y.Z  --yes  --uninstall [--purge]  --dry-run  --help
Env: DNSPANEL_DOMAIN, DNSPANEL_IP, DNSPANEL_VERSION
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="${2:?--version needs a value}"; shift 2 ;;
    --version=*) VERSION="${1#*=}"; shift ;;
    --yes|-y) YES=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --purge) PURGE=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --help|-h) usage; exit 0 ;;
    --) shift; while [ $# -gt 0 ]; do POS+=("$1"); shift; done ;;
    -*) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
    *) POS+=("$1"); shift ;;
  esac
done
[ -n "${POS[0]:-}" ] && DOMAIN="${POS[0]}"
[ -n "${POS[1]:-}" ] && PUBIP="${POS[1]}"

die() { echo "ERROR: $*" >&2; exit 1; }

# --- uninstall passthrough (no download needed) ---------------------------
if [ "$UNINSTALL" = 1 ]; then
  [ "$(id -u)" -eq 0 ] || die "run as root: sudo bash get.sh --uninstall"
  if [ -x /opt/dnspanel/dnspanel ]; then
    if [ "$PURGE" = 1 ]; then exec /opt/dnspanel/dnspanel uninstall --purge
    else exec /opt/dnspanel/dnspanel uninstall; fi
  fi
  die "dnspanel is not installed (/opt/dnspanel/dnspanel not found)"
fi

# --- checks ----------------------------------------------------------------
if [ "$(id -u)" -ne 0 ] && [ "${DNSPANEL_ALLOW_NONROOT:-0}" != 1 ]; then
  die "run as root, e.g.: curl -fsSL https://raw.githubusercontent.com/$REPO/main/get.sh | sudo bash -s -- <domain> <vps-ip>"
fi
[ "$(uname -s)" = "Linux" ] || die "dnspanel needs a Linux VPS (got $(uname -s))"
case "$(uname -m)" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) die "unsupported architecture $(uname -m) (bundles exist for amd64 and arm64)" ;;
esac
command -v tar >/dev/null 2>&1 || die "tar not found (apt install tar)"
if command -v sha256sum >/dev/null 2>&1; then SHA_CMD="sha256sum"
elif command -v shasum >/dev/null 2>&1; then SHA_CMD="shasum -a 256"
else die "sha256sum not found (apt install coreutils)"; fi
if command -v curl >/dev/null 2>&1; then DL="curl"
elif command -v wget >/dev/null 2>&1; then DL="wget"
else die "curl or wget required (apt install curl)"; fi

download() { # url outfile
  if [ "$DL" = curl ]; then curl -fsSL --retry 3 -o "$2" "$1"
  else wget -q -O "$2" "$1"; fi
}
fetch_stdout() { # url
  if [ "$DL" = curl ]; then curl -fsSL --max-time 15 "$1"
  else wget -qO- -T 15 "$1"; fi
}

# --- prompts (read from tty so `curl | bash` still works) -------------------
PROMPT_IN="${DNSPANEL_PROMPT_IN:-/dev/tty}"
# Open the prompt source once on fd 3 so consecutive prompts advance
# through it (a terminal, or a file in tests).
if [ -r "$PROMPT_IN" ]; then exec 3<"$PROMPT_IN" || true; fi
prompt() { # label default -> echoes answer
  local label="$1" def="${2:-}" ans=""
  if [ -e /proc/self/fd/3 ] || [ -r "$PROMPT_IN" ]; then
    if [ -n "$def" ]; then printf '%s [%s]: ' "$label" "$def" >&2
    else printf '%s: ' "$label" >&2; fi
    IFS= read -r ans <&3 || ans=""
  fi
  ans="$(printf '%s' "$ans" | tr -d '[:space:]')"
  [ -n "$ans" ] && printf '%s' "$ans" || printf '%s' "$def"
}

detect_ip() {
  local ip=""
  ip="$(fetch_stdout https://api.ipify.org 2>/dev/null || true)"
  case "$ip" in *[!0-9.]*|"") ip="$(fetch_stdout https://ifconfig.me/ip 2>/dev/null || true)" ;; esac
  case "$ip" in *[!0-9.]*|"") printf '' ;; *) printf '%s' "$ip" ;; esac
}

if [ -z "$DOMAIN" ]; then
  if [ "$YES" = 1 ]; then
    die "domain required: pass it as argument or set DNSPANEL_DOMAIN (use a separate cheap domain, not your main website domain)"
  fi
  echo "dnspanel one-go installer (DNSTT + Slipstream + SSH, coexists with v2ray panels)"
  DOMAIN="$(prompt 'Tunnel domain (separate cheap domain, e.g. example.com)' '')"
  [ -n "$DOMAIN" ] || die "domain is required"
fi
if [ -z "$PUBIP" ]; then
  DETECTED="$(detect_ip)"
  if [ "$YES" = 1 ]; then
    PUBIP="$DETECTED"
    [ -n "$PUBIP" ] || die "could not auto-detect public IP: pass it as argument or set DNSPANEL_IP"
  else
    PUBIP="$(prompt 'VPS public IP' "$DETECTED")"
    [ -n "$PUBIP" ] || die "public IP is required"
  fi
fi

# --- resolve version ---------------------------------------------------------
if [ -n "$VERSION" ]; then
  TAG="v${VERSION#v}"
else
  API="${DNSPANEL_API_BASE:-https://api.github.com}/repos/$REPO/releases/latest"
  TAG="$(fetch_stdout "$API" 2>/dev/null | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1 || true)"
  if [ -z "$TAG" ] && [ "$DL" = curl ]; then
    # fallback: releases/latest redirect target
    TAG="$(curl -fsSLI "https://github.com/$REPO/releases/latest" 2>/dev/null \
      | tr -d '\r' | sed -n 's|^[Ll]ocation: .*/releases/tag/||p' | head -1 || true)"
  fi
  [ -n "$TAG" ] || die "could not resolve latest release from GitHub (offline or rate-limited); pin one with --version vX.Y.Z"
fi
VER="${TAG#v}"
ASSET="dnspanel-$VER-linux-$ARCH.tar.gz"
BASE="${DNSPANEL_RELEASE_BASE:-https://github.com/$REPO/releases/download}"
ASSET_URL="$BASE/$TAG/$ASSET"
SUMS_URL="$BASE/$TAG/SHA256SUMS.txt"

echo "==> dnspanel $TAG ($ARCH) for domain $DOMAIN, IP $PUBIP"
if [ -x /opt/dnspanel/dnspanel ]; then
  echo "    existing install found: this is an upgrade, config/keys/accounts/password are preserved"
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "==> Downloading $ASSET"
download "$ASSET_URL" "$TMP/$ASSET" || die "download failed: $ASSET_URL"
download "$SUMS_URL" "$TMP/SHA256SUMS.txt" || die "download failed: $SUMS_URL"

echo "==> Verifying SHA-256"
EXPECTED="$(awk -v a="$ASSET" '$2 == a || $2 == "*"a {print $1}' "$TMP/SHA256SUMS.txt" | head -1)"
[ -n "$EXPECTED" ] || die "SHA256SUMS.txt has no entry for $ASSET; aborting"
ACTUAL="$($SHA_CMD "$TMP/$ASSET" | awk '{print $1}')"
if [ "$ACTUAL" != "$EXPECTED" ]; then
  die "SHA-256 mismatch for $ASSET (got $ACTUAL, want $EXPECTED); aborting, nothing installed"
fi
echo "    OK $ACTUAL"

tar -xzf "$TMP/$ASSET" -C "$TMP"
BUNDLE_DIR="$(find "$TMP" -maxdepth 2 -name install.sh -exec dirname {} \; | head -1)"
[ -n "$BUNDLE_DIR" ] || die "bundle has no install.sh; aborting"

if [ "$DRY_RUN" = 1 ]; then
  echo "==> Dry run: verified $ASSET, would run: $BUNDLE_DIR/install.sh $DOMAIN $PUBIP"
  exit 0
fi

echo "==> Installing (coexistence-safe: other programs are never touched;"
echo "    dnspanel auto-picks free ports for itself if defaults are taken)"
INSTALL_LOG="$TMP/install.log"
bash "$BUNDLE_DIR/install.sh" "$DOMAIN" "$PUBIP" 2>&1 | tee "$INSTALL_LOG"

# --- clean summary -----------------------------------------------------------
echo
echo "============================================================"
echo "dnspanel $TAG installed for $DOMAIN ($PUBIP)"
grep -E "PANEL PASSWORD|Panel:|Panel cert" "$INSTALL_LOG" || true
echo "  (password is shown once above on first install; reset anytime:"
echo "   sudo dnspanel passwd)"
grep -E "coexistence:" "$INSTALL_LOG" || true
if [ -x /opt/dnspanel/dnspanel ]; then
  echo "Public ports (open these in VPS firewall/security group):"
  /opt/dnspanel/dnspanel ports 2>/dev/null | sed 's/^/  /' || true
  echo "SSH configs: panel SSH page, or: dnspanel ssh output"
  /opt/dnspanel/dnspanel ssh list 2>/dev/null | sed 's/^/  /' || true
  echo "Create these 4 DNS records at your provider (Cloudflare A = grey cloud):"
  /opt/dnspanel/dnspanel dns-records 2>/dev/null | sed 's/^/  /' || true
fi
echo "Next steps:"
echo " 1. Create the 4 DNS records above (TTL 300)."
echo " 2. Open the panel, run Test (or: dnspanel test --public)."
echo " 3. Copy links from Output (Nekoray) and SSH page."
echo " 4. Updates later: panel banner one-click, sudo dnspanel update,"
echo "    or re-run this same one-liner."
echo "============================================================"
