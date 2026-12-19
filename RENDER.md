# Deploying Kila Society on Render

This repository is ready to deploy as a **Render Web Service** (Node).

## 1. Render service settings

- **Language / Runtime:** Node
- **Build Command:** `npm install`
- **Start Command:** `npm start`
- **Auto-Deploy:** Yes (every push to `main` deploys automatically)

## 2. Environment variables (Render dashboard -> Environment)

| Key | Value | Notes |
| --- | --- | --- |
| `KILA_ADMIN_USER` | `admin` | Admin login username |
| `KILA_ADMIN_PASS` | a strong password (8+ chars) | Required — the server refuses to start without it |
| `KILA_HTTPS` | `off` | Render terminates HTTPS for you |
| `KILA_SFU` | `off` | No local SFU on Render (Render has no UDP ingress) |
| `LIVEKIT_URL` | `wss://YOUR-PROJECT.livekit.cloud` | From LiveKit Cloud -> Project Settings |
| `LIVEKIT_API_KEY` | your LiveKit API key | From LiveKit Cloud -> Project Settings -> Keys |
| `LIVEKIT_API_SECRET` | your LiveKit API secret | Same place |
| `KILA_DATA_DIR` | `/var/data` | Optional — only with a Render Disk mounted at `/var/data` |

## 3. LiveKit Cloud (needed for 50+ participants on Render)

Render Web Services only expose normal HTTPS traffic on one port — they cannot receive the
UDP audio/video streams that the bundled local LiveKit SFU needs. Instead, the app supports
**LiveKit Cloud** as its media server:

1. Sign in at https://cloud.livekit.io and create a project (free tier available; check current
   minute limits in the LiveKit dashboard).
2. Open **Settings -> Keys** and copy the **API Key** and **API Secret**.
3. The project URL is shown as `wss://<project>.livekit.cloud`.
4. Add `LIVEKIT_URL`, `LIVEKIT_API_KEY`, `LIVEKIT_API_SECRET` in Render's Environment tab and redeploy.

How it works: the Render server still handles the website, sign-in and chat, and now issues
LiveKit Cloud access tokens (`POST /api/livekit/token`). Each phone connects directly to LiveKit
Cloud for audio/video, so 50+ members on mobile data from different places can join the same
meeting link (`https://<your-service>.onrender.com/community.html`).

Without the three `LIVEKIT_*` variables the meeting still works, but falls back to direct
peer-to-peer WebRTC (only ~6–8 phones — fine for testing, not for a 50-person assembly).

## 4. Render free-tier notes

- **Sleep:** Free web services spin down after 15 minutes without traffic; the first visit after
  that takes ~30–60 seconds to wake up. Opening the meeting keeps it awake.
- **Disk:** Free services have an ephemeral filesystem — admin changes (meeting settings,
  announcements, member applications, chat history) are lost on every deploy or restart.
  To keep them, attach a **Render Disk** (paid instance type required) mounted at `/var/data`
  and set `KILA_DATA_DIR=/var/data`. The server then stores `data/` and `uploads/` there.
- **Uploads:** Membership payment receipts and gallery images are saved under `uploads/`
  (`$KILA_DATA_DIR/uploads` when using a disk).

## 4b. Changing the admin username / password

Sign in to `admin.html` and open the **9. Account** tab:

- Enter the current password, then change the admin username, the password, or both.
- The new username and a salted hash of the new password are stored in
  `data/admin.json` (or `$KILA_DATA_DIR/admin.json` when using a disk). That file is never served
  publicly and is excluded from Git.
- Changing the credentials signs out every other admin session and keeps the current browser
  signed in with a fresh token.
- `KILA_ADMIN_USER` / `KILA_ADMIN_PASS` are the initial credentials used until the first change.
  On Render **without** a persistent disk, `admin.json` is lost on restart/redeploy and the env
  values apply again — attach a disk (and set `KILA_DATA_DIR`) or update the env values too.

## 5. Pages

- Meeting: `https://<your-service>.onrender.com/community.html`
- Admin: `https://<your-service>.onrender.com/admin.html`
- Home: `https://<your-service>.onrender.com/`

## Local / Wi-Fi usage (unchanged)

On a local PC, `start-local.bat` still runs the bundled local LiveKit SFU with no cloud account
needed. The cloud mode only activates when the `LIVEKIT_*` variables are present.
