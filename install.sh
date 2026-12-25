#!/usr/bin/env bash
# dnspanel installer — DNSTT + Slipstream + SSH panel for a Linux VPS (systemd).
# Coexistence: never stops/kills/reconfigures other programs (v2ray panels,
# xray, nginx, system sshd, systemd-resolved). Only its own unit/user/dirs,
# additive ufw rules (only if ufw already active), and auto-picked free
# ports for panel/SSH if the defaults are taken.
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
# Upgrade safety: stop ONLY dnspanel's own service before replacing binaries.
systemctl stop dnspanel 2>/dev/null || true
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

echo "==> Installing systemd service (+ self-update helper units)"
/opt/dnspanel/dnspanel install
systemctl restart dnspanel
sleep 2
systemctl --no-pager --lines=5 status dnspanel || true

# Firewall: only touch ufw if it is already active, additive rules only,
# for dnspanel's actual configured public ports (panel/SSH may auto-pick).
PORTS="$(/opt/dnspanel/dnspanel ports 2>/dev/null || printf '53/udp\n18443/tcp\n2222/tcp\n')"
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  echo "==> ufw is active: opening dnspanel ports (additive, nothing else touched):"
  for prt in $PORTS; do
    ufw allow "$prt" comment dnspanel >/dev/null && echo "    ufw allow $prt"
  done
else
  echo "NOTE: make sure your VPS firewall/security group allows inbound:"
  for prt in $PORTS; do echo "      $prt"; done
fi

# Health check (honest success reporting)
HEALTHY=0
for i in 1 2 3 4 5 6 7 8 9 10; do
  if /opt/dnspanel/dnspanel status >/dev/null 2>&1; then HEALTHY=1; break; fi
  sleep 1
done
if [ "$HEALTHY" != 1 ]; then
  echo "WARNING: dnspanel service did not answer yet. Check: systemctl status dnspanel; dnspanel logs; dnspanel test" >&2
fi

echo
echo "============================================================"
if [ "$HEALTHY" = 1 ]; then echo "dnspanel is installed and running."; else echo "dnspanel installed (see warning above)."; fi
grep -E "PANEL PASSWORD|Panel:|Panel cert|SSH|coexistence" "$INIT_OUT" || true
echo
echo "Next steps:"
echo " 1. Open the panel URL above and log in (self-signed HTTPS warning is expected)."
echo " 2. If you did not pass a domain: fill Setup (separate cheap domain + public IP), Save."
echo " 3. Create the DNS records shown in the panel (DNS Records page) / printed above."
echo "    Cloudflare: A records must be DNS only (grey cloud), never proxied."
echo " 4. Run the panel Test page (or: dnspanel test --public)."
echo " 5. Copy your links from the Output page (or: dnspanel output). SSH configs: SSH page / dnspanel ssh output."
echo " 6. Updates: panel banner one-click, or: sudo dnspanel update"
echo "============================================================"
rm -f "$INIT_OUT"
