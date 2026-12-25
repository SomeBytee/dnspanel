#!/usr/bin/env bash
# dnspanel installer — DNSTT + Slipstream panel for a Linux VPS (systemd).
# Usage:
#   sudo ./install.sh [base-domain] [public-ip]
#   sudo ./install.sh example.com 203.0.113.7
# Re-running updates the program and keeps config/keys/password.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root:  sudo ./install.sh $*" >&2
  exit 1
fi

SRC="$(cd "$(dirname "$0")" && pwd)"
DOMAIN="${1:-}"
PUBIP="${2:-}"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64)  ;;
  aarch64|arm64) ;;
  *) echo "Unsupported architecture: $ARCH (bundles exist for amd64 and arm64)" >&2; exit 1 ;;
esac
for f in dnspanel bin/dnstt-server bin/dnstt-client bin/slipstream-server bin/slipstream-client; do
  if [ ! -f "$SRC/$f" ]; then
    echo "Missing $SRC/$f — extract the full bundle first and run install.sh from inside it." >&2
    exit 1
  fi
done
if ! command -v systemctl >/dev/null 2>&1; then
  echo "systemd not found. This installer needs systemd (Ubuntu/Debian VPS)." >&2
  echo "You can still run it manually: ./dnspanel init && ./dnspanel serve" >&2
  exit 1
fi

echo "==> Installing dnspanel to /opt/dnspanel"
id -u dnspanel >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin dnspanel
mkdir -p /opt/dnspanel/bin /etc/dnspanel /var/lib/dnspanel /var/log/dnspanel
install -m 0755 "$SRC/dnspanel" /opt/dnspanel/dnspanel
for b in dnstt-server dnstt-client slipstream-server slipstream-client; do
  install -m 0755 "$SRC/bin/$b" "/opt/dnspanel/bin/$b"
done
ln -sf /opt/dnspanel/dnspanel /usr/local/bin/dnspanel
chown -R dnspanel:dnspanel /etc/dnspanel /var/lib/dnspanel /var/log/dnspanel
chmod 750 /etc/dnspanel /var/lib/dnspanel /var/log/dnspanel

# Warn about systemd-resolved stub on 127.0.0.53 (does not block 0.0.0.0:53
# in most setups, but if the demux fails to bind, README has the exact fix).
if grep -qs "127.0.0.53" /etc/resolv.conf; then
  echo "NOTE: systemd-resolved stub (127.0.0.53) detected."
  echo "      If dnspanel logs say port 53 is in use, apply the fix in README"
  echo "      section 'Port 53 conflict (systemd-resolved)'."
fi

echo "==> Initializing config (existing config/keys are kept)"
INIT_OUT="$(mktemp)"
if [ -n "$DOMAIN" ]; then
  /opt/dnspanel/dnspanel init --non-interactive --domain "$DOMAIN" ${PUBIP:+--ip "$PUBIP"} | tee "$INIT_OUT"
else
  /opt/dnspanel/dnspanel init --non-interactive ${PUBIP:+--ip "$PUBIP"} | tee "$INIT_OUT"
fi
chown -R dnspanel:dnspanel /etc/dnspanel /var/lib/dnspanel /var/log/dnspanel

echo "==> Installing systemd service"
systemctl stop dnspanel 2>/dev/null || true
/opt/dnspanel/dnspanel install
systemctl restart dnspanel
sleep 2
systemctl --no-pager --lines=5 status dnspanel || true

# Firewall: only touch ufw if it is already active.
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  echo "==> ufw is active: opening 53/udp and 18443/tcp"
  ufw allow 53/udp >/dev/null
  ufw allow 18443/tcp >/dev/null
  ufw status | grep -E "53/udp|18443" || true
else
  echo "NOTE: make sure your VPS firewall/security group allows inbound UDP 53"
  echo "      and TCP 18443 (panel). If ufw is active later: ufw allow 53/udp; ufw allow 18443/tcp"
fi

echo
echo "============================================================"
echo "dnspanel is installed and running."
grep -E "PANEL PASSWORD|Panel:|Panel cert" "$INIT_OUT" || true
echo
echo "Next steps:"
echo " 1. Open the panel URL above and log in (self-signed HTTPS warning is expected)."
echo " 2. If you did not pass a domain: fill Setup (separate cheap domain + public IP), Save."
echo " 3. Create the DNS records shown in the panel (DNS Records page) / printed above."
echo "    Cloudflare: A records must be DNS only (grey cloud), never proxied."
echo " 4. Run the panel Test page (or: dnspanel test --public)."
echo " 5. Copy your links from the Output page (or: dnspanel output)."
echo "============================================================"
rm -f "$INIT_OUT"
