#!/usr/bin/env bash
# ============================================================================
#  Kila Society — public cloud deployment (Ubuntu 22.04 / 24.04, run as root)
#
#  Usage (from the project folder on the VPS):
#    DOMAIN=meet.example.com bash deploy/deploy.sh
#    DOMAIN=203.0.113.10   bash deploy/deploy.sh   # no domain: self-signed HTTPS on the IP
#    ADMIN_PASS='...'      bash deploy/deploy.sh   # optional; a strong one is generated if omitted
#
#  What it does:
#   - installs Node.js 24 (and Caddy for automatic Let's Encrypt HTTPS when DOMAIN is a hostname)
#   - copies the Kila site + 50-person LiveKit meeting engine to /opt/kila
#   - downloads the Linux LiveKit SFU binary
#   - writes /opt/kila/kila.env and a systemd service (auto-starts on boot, restarts on crash)
#   - opens the firewall ports: 80/tcp, 443/tcp, 7881/tcp, 50000-50400/udp
# ============================================================================
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR="${APP_DIR:-/opt/kila}"
DOMAIN="${DOMAIN:-}"
ADMIN_USER="${ADMIN_USER:-admin}"
ADMIN_PASS="${ADMIN_PASS:-}"
LIVEKIT_VERSION="1.14.1"

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root (sudo bash deploy/deploy.sh)"
  exit 1
fi

# Normalize DOMAIN (strip https:// and any path)
DOMAIN="$(printf '%s' "$DOMAIN" | sed -E 's#^https?://##; s#/.*$##')"
IS_IP=0
if printf '%s' "$DOMAIN" | grep -Eq '^[0-9]+(\.[0-9]+){3}$'; then IS_IP=1; fi
USE_CADDY=0
if [ -n "$DOMAIN" ] && [ "$IS_IP" -eq 0 ]; then USE_CADDY=1; fi

echo "==> Installing base packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y curl ca-certificates tar xz-utils openssl ufw

# ---------- Node.js 24 ----------
NEED_NODE=1
if command -v node >/dev/null 2>&1; then
  NODE_MAJOR="$(node -p 'parseInt(process.versions.node.split(".")[0],10)' 2>/dev/null || echo 0)"
  if [ "$NODE_MAJOR" -ge 22 ]; then NEED_NODE=0; fi
fi
if [ "$NEED_NODE" -eq 1 ]; then
  echo "==> Installing Node.js 24..."
  curl -fsSL https://deb.nodesource.com/setup_24.x | bash -
  apt-get install -y nodejs
fi
NODE_BIN="$(command -v node)"
echo "    node: $($NODE_BIN --version) ($NODE_BIN)"

# ---------- Caddy (only for a real hostname; gives automatic Let's Encrypt HTTPS) ----------
if [ "$USE_CADDY" -eq 1 ]; then
  if ! command -v caddy >/dev/null 2>&1; then
    echo "==> Installing Caddy (automatic HTTPS for $DOMAIN)..."
    apt-get install -y debian-keyring debian-archive-keyring apt-transport-https gnupg
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
    curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
    apt-get update -y
    apt-get install -y caddy
  fi
fi

# ---------- Copy the app ----------
echo "==> Copying Kila app files to $APP_DIR ..."
mkdir -p "$APP_DIR/vendor/livekit" "$APP_DIR/data" "$APP_DIR/uploads"
for f in server.js index.html community.html admin.html about.html announcements.html join.html memories.html payment.html logo.jpg logo.svg password-toggle.css password-toggle.js livekit.bundle.js; do
  if [ -f "$SRC/$f" ]; then cp -f "$SRC/$f" "$APP_DIR/$f"; fi
done
# Preserve live data on redeploys; copy bundled empty/template JSON only if missing.
for f in "$SRC"/data/*.json; do
  [ -f "$f" ] || continue
  base="$(basename "$f")"
  if [ ! -f "$APP_DIR/data/$base" ]; then cp "$f" "$APP_DIR/data/$base"; fi
done

# ---------- LiveKit SFU binary (Linux) ----------
case "$(uname -m)" in
  aarch64|arm64) LK_ARCH="arm64" ;;
  *) LK_ARCH="amd64" ;;
esac
if [ ! -x "$APP_DIR/vendor/livekit/livekit-server" ]; then
  echo "==> Downloading LiveKit SFU v${LIVEKIT_VERSION} (linux_${LK_ARCH})..."
  TMPD="$(mktemp -d)"
  curl -fsSL -o "$TMPD/livekit.tar.gz" "https://github.com/livekit/livekit/releases/download/v${LIVEKIT_VERSION}/livekit_${LIVEKIT_VERSION}_linux_${LK_ARCH}.tar.gz"
  tar -xzf "$TMPD/livekit.tar.gz" -C "$APP_DIR/vendor/livekit"
  rm -rf "$TMPD"
  chmod +x "$APP_DIR/vendor/livekit/livekit-server"
fi

# ---------- Public IP + admin password ----------
PUBIP="${PUBLIC_IP:-$(curl -fsS --max-time 10 https://api.ipify.org 2>/dev/null || true)}"
if [ -z "$PUBIP" ]; then PUBIP="$(hostname -I | awk '{print $1}')"; fi
NODE_IP="${KILA_SFU_NODE_IP:-$PUBIP}"

if [ -z "$ADMIN_PASS" ] && [ -f "$APP_DIR/kila.env" ]; then
  ADMIN_PASS="$(grep -E '^KILA_ADMIN_PASS=' "$APP_DIR/kila.env" | head -1 | cut -d= -f2- || true)"
fi
if [ -z "$ADMIN_PASS" ]; then
  ADMIN_PASS="Kila-$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | cut -c1-14)"
fi
if [ "${#ADMIN_PASS}" -lt 8 ] || [ "$ADMIN_PASS" = "admin1234" ]; then
  echo "ERROR: ADMIN_PASS must be at least 8 characters (and not admin1234)."
  exit 1
fi

if [ "$USE_CADDY" -eq 1 ]; then
  NODE_PORT=3000; NODE_HOST=127.0.0.1; NODE_HTTPS=off; NODE_HTTPS_PORT=0
else
  NODE_PORT=80; NODE_HOST=0.0.0.0; NODE_HTTPS=on; NODE_HTTPS_PORT=443
fi

cat > "$APP_DIR/kila.env" <<EOF
KILA_ADMIN_USER=$ADMIN_USER
KILA_ADMIN_PASS=$ADMIN_PASS
PORT=$NODE_PORT
KILA_HOST=$NODE_HOST
KILA_NO_OPEN=1
KILA_HTTPS=$NODE_HTTPS
KILA_HTTPS_PORT=$NODE_HTTPS_PORT
KILA_SFU=on
KILA_SFU_PORT=7880
KILA_SFU_TCP_PORT=7881
KILA_SFU_UDP_START=50000
KILA_SFU_UDP_END=50400
KILA_SFU_NODE_IP=$NODE_IP
KILA_TLS_EXTRA_IPS=$PUBIP
EOF
chmod 600 "$APP_DIR/kila.env"
echo "==> Wrote $APP_DIR/kila.env (node_ip=$NODE_IP, mode=$([ "$USE_CADDY" -eq 1 ] && echo "domain $DOMAIN via Caddy" || echo "direct HTTPS on IP"))"

# ---------- Caddy reverse proxy (domain mode) ----------
if [ "$USE_CADDY" -eq 1 ]; then
  echo "==> Configuring Caddy for https://$DOMAIN ..."
  cat > /etc/caddy/Caddyfile <<EOF
$DOMAIN {
	@livekit path /rtc* /settings* /regions* /validate*
	handle @livekit {
		reverse_proxy 127.0.0.1:7880
	}
	handle {
		reverse_proxy 127.0.0.1:3000 {
			flush_interval -1
		}
	}
}
EOF
fi

# ---------- systemd service ----------
echo "==> Installing systemd service..."
cat > /etc/systemd/system/kila.service <<EOF
[Unit]
Description=Kila Society website and LiveKit meeting server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$APP_DIR
ExecStart=$NODE_BIN --env-file=$APP_DIR/kila.env $APP_DIR/server.js
Restart=always
RestartSec=3
KillMode=control-group
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable kila >/dev/null 2>&1 || true
systemctl restart kila
if [ "$USE_CADDY" -eq 1 ]; then
  systemctl enable caddy >/dev/null 2>&1 || true
  systemctl reload caddy 2>/dev/null || systemctl restart caddy
fi

# ---------- Firewall ----------
echo "==> Opening firewall ports (22, 80, 443, 7881/tcp, 50000-50400/udp)..."
ufw allow 22/tcp >/dev/null 2>&1 || true
ufw allow 80/tcp >/dev/null 2>&1 || true
ufw allow 443/tcp >/dev/null 2>&1 || true
ufw allow 7881/tcp >/dev/null 2>&1 || true
ufw allow 50000:50400/udp >/dev/null 2>&1 || true
ufw --force enable >/dev/null 2>&1 || true

sleep 4
echo "==> Health check:"
curl -fsS --max-time 8 "http://127.0.0.1:${NODE_PORT}/api/site" | head -c 300 || true
echo
if pgrep -x livekit-server >/dev/null 2>&1; then
  echo "    LiveKit SFU: running"
else
  echo "    WARNING: LiveKit SFU is not running yet. Check: journalctl -u kila -n 80 --no-pager"
fi

if [ "$USE_CADDY" -eq 1 ]; then PUBLIC_URL="https://${DOMAIN}/community.html"; else PUBLIC_URL="https://${DOMAIN:-$PUBIP}/community.html"; fi
echo
echo "=============================================================="
echo " Kila Society is deployed."
echo " Meeting link : $PUBLIC_URL"
echo " Admin page   : ${PUBLIC_URL%/community.html}/admin.html"
echo " Admin login  : $ADMIN_USER / $ADMIN_PASS"
echo " Logs         : journalctl -u kila -f"
echo "=============================================================="
