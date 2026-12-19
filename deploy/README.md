# Kila Society — Public Cloud Deployment (mobile data from anywhere)

This folder deploys the Kila Society site **and** the 50+ participant LiveKit meeting engine on a small Ubuntu server with a public address, so members can join from different places on mobile data with one normal link — no app to install, no certificate warning when a domain is used.

## What you need

1. **A small Ubuntu VPS with a public IPv4** — 1–2 GB RAM is enough; 2 GB recommended for 50 participants.
   - Examples: Hetzner CX22 (~€4/mo), DigitalOcean Basic Droplet ($6/mo), Vultr, Linode, or Oracle Cloud Always Free.
   - Any provider works as long as it gives a public IPv4 and allows inbound **UDP**.
2. **A domain or subdomain (strongly recommended)** — e.g. `meet.kilasociety.com` with an **A record** pointing to the VPS IP. This gives automatic free HTTPS (Let's Encrypt), which phones require for camera/microphone.
   - Without a domain the script still works: it serves self-signed HTTPS on the raw IP (phones show a certificate warning).
   - Free option: a DuckDNS subdomain (e.g. `kilasociety.duckdns.org`) pointing to the VPS IP works with Let's Encrypt too.

## Provider firewall (important)

Besides the server's own firewall (configured by the script), open these ports in the provider's firewall / security group / security list if one exists:

| Port | Protocol | Purpose |
| --- | --- | --- |
| 22 | TCP | SSH management |
| 80 | TCP | HTTPS certificate setup + redirect |
| 443 | TCP | Website + meeting login/signaling |
| 7881 | TCP | LiveKit media fallback |
| 50000–50400 | UDP | LiveKit media (audio/video) |

## Option A — automatic (recommended)

Add the SSH public key in `deploy/kila_deploy_key.pub` to the VPS when creating it (or to `~/.ssh/authorized_keys`), then provide the VPS IP and domain. Deployment is then done remotely with `deploy.sh`.

## Option B — manual (run it yourself)

Easiest — upload one zip and run it (works the same from Windows PowerShell, macOS or Linux):

```powershell
# 1. Upload the small cloud package (609 KB) to the server
scp "C:\Users\TEXA\OneDrive\Desktop\kila society\deploy\kila-cloud.zip" root@SERVER_IP:/root/kila-cloud.zip

# 2. Unzip and deploy on the server (replace meet.example.com with your domain; omit DOMAIN=... for IP mode)
ssh root@SERVER_IP "apt-get update -y && apt-get install -y unzip && rm -rf /root/kila && mkdir -p /root/kila && unzip -q /root/kila-cloud.zip -d /root/kila && cd /root/kila && DOMAIN=meet.example.com bash deploy/deploy.sh"
```

If you prefer, the full `kila society.zip` (21 MB, includes the Windows `.exe`) contains the same `deploy/deploy.sh` — it can be uploaded instead of `kila-cloud.zip`, and the already-included `deploy/kila-cloud.zip` extracted on the server.

Server login is usually `root@SERVER_IP` (Hetzner, DigitalOcean, Vultr) or `ubuntu@SERVER_IP` (some Oracle/EC2 images use `sudo`): prefix the on-server command with `sudo` if you are not root.

The script prints the final meeting link and the admin login at the end. It also:

- installs Node.js 24 and Caddy (Caddy only when `DOMAIN` is a hostname, for automatic HTTPS)
- downloads the Linux LiveKit SFU binary
- installs a systemd service `kila` (auto-starts on boot, restarts on crash); the LiveKit SFU starts automatically with it
- keeps `/opt/kila/data` across redeploys
- logs: `journalctl -u kila -f`

## After deployment

- Meeting page: `https://YOUR-DOMAIN/community.html`
- Admin page: `https://YOUR-DOMAIN/admin.html`
- Set the meeting details, room name, and status from the admin page as usual.
- Members sign in / join from the same portal pages as before (`index.html`, `join.html`, `community.html`).

## Notes for 50+ participants on mobile data

- The VPS uploads one adaptive stream per viewer; choose a server location close to Ethiopia (Europe / Middle East, e.g. Frankfurt, Paris, Milan) to keep latency low.
- Encourage most members to join **audio-only** (camera off); 50 simultaneous video streams needs much more bandwidth/CPU than 50 audio streams. The engine automatically sends lower-resolution video layers to phones and pauses tiles that are not visible.
- LiveKit adapts to poor mobile networks (simulcast, dynacast, automatic reconnect). Only the meeting/website ports above are needed — no extra app.
