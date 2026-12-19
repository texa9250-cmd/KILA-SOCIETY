const http = require("http");
const https = require("https");
const os = require("os");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const tls = require("tls");

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.KILA_HOST || "0.0.0.0"; // listen on Wi-Fi/LAN too, so phones can connect
const HTTPS_PORT = Number(process.env.KILA_HTTPS_PORT || 3443);
const HTTPS_DISABLED = ["0", "off", "false", "no"].includes(String(process.env.KILA_HTTPS || "").toLowerCase()) || HTTPS_PORT === 0;
const ROOT = __dirname;
// KILA_DATA_DIR lets cloud hosts (Render persistent disk) keep data/uploads outside the app folder.
const DATA_DIR = process.env.KILA_DATA_DIR ? path.resolve(process.env.KILA_DATA_DIR) : path.join(ROOT, "data");
const UPLOADS_DIR = process.env.KILA_DATA_DIR ? path.join(DATA_DIR, "uploads") : path.join(ROOT, "uploads");
const TLS_DIR = path.join(DATA_DIR, "tls");

const TYPES = {
  ".html": "text/html; charset=utf-8", ".css": "text/css", ".js": "text/javascript",
  ".json": "application/json", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
  ".webp": "image/webp", ".gif": "image/gif", ".svg": "image/svg+xml", ".ico": "image/x-icon"
};

const FILES = {
  memories: path.join(DATA_DIR, "memories.json"),
  payments: path.join(DATA_DIR, "payments.json"),
  plans: path.join(DATA_DIR, "plans.json"),
  announcements: path.join(DATA_DIR, "announcements.json"),
  members: path.join(DATA_DIR, "members.json"),
  site: path.join(DATA_DIR, "site.json"),
  messages: path.join(DATA_DIR, "messages.json"),
  gmail: path.join(DATA_DIR, "gmail.json"),
  chat: path.join(DATA_DIR, "chat.json")
};

const PROTECTED_STATIC = new Set([
  "/data/admin.json",
  "/data/gmail.json",
  "/data/messages.json",
  "/data/payments.json",
  "/data/members.json",
  "/data/chat.json",
  "/data/staff.json"
]);

const TREASURER_CODE = process.env.KILA_TREASURER_CODE || "1234";
const MEMBER_TARGET = Number(process.env.KILA_MEMBER_TARGET || 35);
const ADMIN_USER = process.env.KILA_ADMIN_USER || "admin";
const ADMIN_PASS = process.env.KILA_ADMIN_PASS || "admin1234";
if (["admin1234", "CHANGE-ME-NOW"].includes(ADMIN_PASS) || ADMIN_PASS.length < 8) {
  console.error("\nSTOP: set a strong admin password (8+ characters) in kila.env: KILA_ADMIN_PASS=...\n");
  process.exit(1);
}
// Admin username/password can be changed from the dashboard; saved (hashed) in data/admin.json.
const ADMIN_FILE = path.join(DATA_DIR, "admin.json");
const WEAK_ADMIN_PASSES = ["admin1234", "CHANGE-ME-NOW"];
const ADMIN_USER_RE = /^[A-Za-z0-9._-]{3,30}$/;
const adminFails = new Map();
const roomAllowed = (room, actor) => room !== "committee" || Boolean(actor && actor.isAdmin);
const COMMITTEE_ONLY = { error: "The committee room is for signed-in admins only." };
/* ---- Staff accounts: a role limits what each person can open ---- */
const STAFF_FILE = path.join(DATA_DIR, "staff.json");
const staffSessions = new Map();
const ROLES = ["payments", "members"];
const readStaff = () => readJson(STAFF_FILE, []);
const writeStaff = v => { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(STAFF_FILE, JSON.stringify(v, null, 2)); };
function staffOf(req) {
  const s = staffSessions.get(getAdminToken(req));
  if (!s || Date.now() > s.expiresAt) return null;
  const st = readStaff().find(x => x.id === s.id && x.active !== false);
  return st ? { id: st.id, name: st.name, username: st.username, roles: st.roles || [] } : null;
}
const can = (req, role) => isAdmin(req) || Boolean((staffOf(req) || { roles: [] }).roles.includes(role));
const cleanRoles = r => [...new Set((Array.isArray(r) ? r : []).filter(x => ROLES.includes(x)))];
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const MEMBER_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const sessions = new Map();
const memberSessions = new Map();

function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(String(pw), salt, 64).toString("hex");
  return salt + ":" + derived;
}

function verifyPassword(pw, stored) {
  if (!stored || !String(stored).includes(":")) return false;
  const [salt, hashHex] = String(stored).split(":");
  try {
    const derived = crypto.scryptSync(String(pw), salt, 64);
    const target = Buffer.from(hashHex, "hex");
    return target.length === derived.length && crypto.timingSafeEqual(derived, target);
  } catch {
    return false;
  }
}

/* Saved admin account (created when the admin changes username/password in the dashboard).
   Until then the KILA_ADMIN_USER / KILA_ADMIN_PASS environment values are used. */
function readAdminRecord() {
  try {
    const rec = JSON.parse(fs.readFileSync(ADMIN_FILE, "utf8"));
    if (rec && typeof rec === "object" && typeof rec.username === "string" && ADMIN_USER_RE.test(rec.username) &&
        typeof rec.passwordHash === "string" && rec.passwordHash.includes(":")) return rec;
  } catch {}
  return null;
}
function adminUsername() {
  const rec = readAdminRecord();
  return rec ? rec.username : ADMIN_USER;
}
function verifyAdminPassword(pw) {
  const rec = readAdminRecord();
  if (rec) return verifyPassword(String(pw || ""), rec.passwordHash);
  const a = crypto.createHash("sha256").update(String(pw || "")).digest();
  const b = crypto.createHash("sha256").update(ADMIN_PASS).digest();
  return crypto.timingSafeEqual(a, b);
}
function verifyAdminCredentials(username, password) {
  const rec = readAdminRecord();
  const name = String(username || "").trim();
  const expected = rec ? rec.username : ADMIN_USER;
  // Compare usernames case-insensitively (and hash both sides so timing does not leak length).
  const ua = crypto.createHash("sha256").update(name.toLowerCase()).digest();
  const ub = crypto.createHash("sha256").update(String(expected).toLowerCase()).digest();
  const userOk = crypto.timingSafeEqual(ua, ub);
  const passOk = verifyAdminPassword(password);
  return userOk && passOk;
}

function getMemberToken(req) {
  const hdr = String(req.headers["x-member-token"] || "").trim();
  if (hdr) return hdr;
  const auth = String(req.headers.authorization || "");
  return auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
}

function getMemberFromReq(req) {
  const token = getMemberToken(req);
  if (!token) return null;
  const sess = memberSessions.get(token);
  if (!sess) return null;
  if (Date.now() > sess.expiresAt) {
    memberSessions.delete(token);
    return null;
  }
  const members = readJson(FILES.members, []);
  return members.find(m => m.id === sess.memberId) || null;
}

function sanitizeMember(m) {
  if (!m) return null;
  const copy = Object.assign({}, m);
  delete copy.passwordHash;
  copy.hasAccount = Boolean(m.passwordHash);
  copy.paidMonths = (m.paidMonths && typeof m.paidMonths === "object") ? m.paidMonths : {};
  return copy;
}

function mergePaidMonths(member, year, months) {
  if (!member.paidMonths || typeof member.paidMonths !== "object") member.paidMonths = {};
  const key = String(year);
  const existing = new Set(Array.isArray(member.paidMonths[key]) ? member.paidMonths[key] : []);
  (Array.isArray(months) ? months : []).forEach(n => {
    const i = Number(n);
    if (Number.isInteger(i) && i >= 0 && i < 12) existing.add(i);
  });
  member.paidMonths[key] = [...existing].sort((a, b) => a - b);
}

function paymentsForMember(payments, m) {
  const key = normPhone(m.phone);
  const lowName = String(m.name || "").trim().toLowerCase();
  return payments.filter(p =>
    (p.memberId && p.memberId === m.id) ||
    (key && normPhone(p.phone) === key) ||
    (lowName && String(p.name || "").trim().toLowerCase() === lowName)
  );
}

function sendJson(res, status, data) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store"
  });
  res.end(JSON.stringify(data));
}

function readJson(filePath, fallback) {
  try {
    const raw = fs.readFileSync(filePath, "utf8");
    const parsed = JSON.parse(raw);
    if (Array.isArray(fallback)) return Array.isArray(parsed) ? parsed : fallback;
    return parsed && typeof parsed === "object" ? parsed : fallback;
  } catch {
    return Array.isArray(fallback) ? [...fallback] : Object.assign({}, fallback);
  }
}

function writeJson(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2), "utf8");
}

function readBody(req, limit = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > limit) {
        reject(new Error("Payload too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        const text = Buffer.concat(chunks).toString("utf8");
        resolve(text ? JSON.parse(text) : {});
      } catch {
        reject(new Error("Invalid JSON"));
      }
    });
    req.on("error", reject);
  });
}

function normPhone(phone) {
  const digits = String(phone || "").replace(/\D/g, "");
  return digits.length >= 9 ? digits.slice(-9) : digits;
}

function getAdminToken(req) {
  const auth = String(req.headers.authorization || "");
  if (auth.startsWith("Bearer ")) return auth.slice(7).trim();
  return String(req.headers["x-admin-token"] || "").trim();
}

function isAdmin(req) {
  const token = getAdminToken(req);
  if (!token) return false;
  const sess = sessions.get(token);
  if (!sess) return false;
  if (Date.now() > sess.expiresAt) {
    sessions.delete(token);
    return false;
  }
  return true;
}

function upsertMemberFromPayment(name, phone) {
  const members = readJson(FILES.members, []);
  const key = normPhone(phone);
  const existing = members.find(m => (key && normPhone(m.phone) === key) || String(m.name || "").toLowerCase() === name.toLowerCase());
  if (existing) return;
  members.push({
    id: "mbr-" + Date.now() + "-" + crypto.randomBytes(2).toString("hex"),
    name,
    phone,
    email: "",
    role: "Member",
    verified: false,
    joinedAt: new Date().toISOString(),
    note: "Registered from monthly payment submission"
  });
  writeJson(FILES.members, members);
}

function enrichMembers(members, payments) {
  return members.map(m => {
    const matched = paymentsForMember(payments, m).slice().sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)));
    const approved = matched.filter(p => p.status === "approved");
    const pending = matched.filter(p => p.status === "pending");
    return Object.assign(sanitizeMember(m), {
      approvedCount: approved.length,
      pendingCount: pending.length,
      totalPaid: approved.reduce((sum, p) => sum + Number(p.amount || 0), 0),
      lastPaymentAt: matched.length ? matched[0].createdAt : "",
      payments: matched
    });
  });
}

function sendGmailSmtp({ user, appPassword, to, replyTo, subject, body, attachment }) {
  return new Promise((resolve, reject) => {
    const cleanUser = String(user || "").replace(/[\r\n]+/g, "").trim();
    const cleanPass = String(appPassword || "").replace(/[\r\n]+/g, "").trim();
    const cleanTo = String(to || cleanUser).replace(/[\r\n]+/g, "").trim();
    const cleanReply = String(replyTo || "").replace(/[\r\n]+/g, "").trim();
    const cleanSubject = String(subject || "Kila Society notification").replace(/[\r\n]+/g, " ").trim();
    if (!cleanUser || !cleanPass || !cleanTo) {
      return reject(new Error("Gmail username, recipient, or App Password missing"));
    }

    const socket = tls.connect({ host: "smtp.gmail.com", port: 465, servername: "smtp.gmail.com" });
    let buffer = "";
    let step = 0;
    let settled = false;

    const finish = (err) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      if (err) reject(err);
      else resolve();
    };

    socket.setTimeout(15000, () => finish(new Error("Gmail SMTP timed out")));
    socket.on("error", (err) => finish(err));

    const sendCmd = (line) => socket.write(line + "\r\n");

    const buildMessage = () => {
      const safeBody = String(body || "").replace(/\r?\n/g, "\r\n").split("\r\n").map(l => (l.startsWith(".") ? "." + l : l)).join("\r\n");
      const baseHeaders = [
        `From: "Kila Society" <${cleanUser}>`,
        `To: <${cleanTo}>`,
        ...(cleanReply ? [`Reply-To: <${cleanReply}>`] : []),
        `Subject: =?UTF-8?B?${Buffer.from(cleanSubject, "utf8").toString("base64")}?=`,
        `Date: ${new Date().toUTCString()}`,
        "MIME-Version: 1.0"
      ];
      if (!attachment || !attachment.base64) {
        return baseHeaders.concat([
          "Content-Type: text/plain; charset=UTF-8",
          "Content-Transfer-Encoding: 8bit"
        ]).join("\r\n") + "\r\n\r\n" + safeBody + "\r\n.";
      }
      const boundary = "----KilaSociety" + crypto.randomBytes(8).toString("hex");
      const wrappedB64 = String(attachment.base64).replace(/(.{76})/g, "$1\r\n");
      const safeFile = String(attachment.filename || "receipt.jpg").replace(/[^A-Za-z0-9._-]/g, "_");
      const mime = String(attachment.contentType || "image/jpeg");
      const parts = [
        ...baseHeaders,
        `Content-Type: multipart/mixed; boundary="${boundary}"`,
        "",
        `--${boundary}`,
        "Content-Type: text/plain; charset=UTF-8",
        "Content-Transfer-Encoding: 8bit",
        "",
        safeBody,
        `--${boundary}`,
        `Content-Type: ${mime}; name="${safeFile}"`,
        "Content-Transfer-Encoding: base64",
        `Content-Disposition: attachment; filename="${safeFile}"`,
        "",
        wrappedB64,
        `--${boundary}--`,
        "."
      ];
      return parts.join("\r\n");
    };

    const handleReply = (code, rawReply) => {
      if (code >= 400) return finish(new Error(`SMTP ${code}: ${rawReply.trim()}`));
      if (step === 0 && code === 220) { step = 1; return sendCmd("EHLO localhost"); }
      if (step === 1 && code === 250) { step = 2; return sendCmd("AUTH LOGIN"); }
      if (step === 2 && code === 334) { step = 3; return sendCmd(Buffer.from(cleanUser, "utf8").toString("base64")); }
      if (step === 3 && code === 334) { step = 4; return sendCmd(Buffer.from(cleanPass, "utf8").toString("base64")); }
      if (step === 4 && code === 235) { step = 5; return sendCmd(`MAIL FROM:<${cleanUser}>`); }
      if (step === 5 && code === 250) { step = 6; return sendCmd(`RCPT TO:<${cleanTo}>`); }
      if (step === 6 && code === 250) { step = 7; return sendCmd("DATA"); }
      if (step === 7 && code === 354) { step = 8; return sendCmd(buildMessage()); }
      if (step === 8 && code === 250) { step = 9; sendCmd("QUIT"); return finish(null); }
    };

    socket.on("data", (chunk) => {
      buffer += chunk.toString("utf8");
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() || "";
      let block = [];
      for (const line of lines) {
        block.push(line);
        if (/^\d{3} /.test(line)) {
          const code = Number(line.slice(0, 3));
          const text = block.join("\n");
          block = [];
          handleReply(code, text);
        }
      }
      if (block.length) buffer = block.join("\r\n") + (buffer ? "\r\n" + buffer : "");
    });
  });
}

/* ==================== LAN HTTPS: PHONE CAMERAS/MICS REQUIRE A SECURE CONTEXT ==================== */
/* Mobile browsers only expose getUserMedia (camera/mic) on https:// or localhost. When phones open
   the site on http://<PC-IP>:3000 the browser blocks the camera. We therefore also serve HTTPS on
   HTTPS_PORT with a locally generated self-signed certificate (no external packages needed). */
function getLanIPv4s() {
  const out = [];
  try {
    for (const list of Object.values(os.networkInterfaces())) {
      for (const ni of list || []) {
        if (ni && ni.family === "IPv4" && !ni.internal && ni.address && !ni.address.startsWith("169.254.")) out.push(ni.address);
      }
    }
  } catch {}
  return [...new Set(out)];
}

function derLen(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  while (n > 0) { bytes.unshift(n & 0xff); n = Math.floor(n / 256); }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function der(tag, ...parts) {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
}
function derInt(value) {
  let buf;
  if (Buffer.isBuffer(value)) buf = value;
  else {
    let hex = Math.max(1, Math.floor(Number(value))).toString(16);
    if (hex.length % 2) hex = "0" + hex;
    buf = Buffer.from(hex, "hex");
  }
  if (buf[0] & 0x80) buf = Buffer.concat([Buffer.from([0]), buf]);
  return der(0x02, buf);
}
function derOid(oid) {
  const p = oid.split(".").map(Number);
  const out = [p[0] * 40 + p[1]];
  for (const v of p.slice(2)) {
    const stack = [];
    let x = v;
    do { stack.unshift(x & 0x7f); x = Math.floor(x / 128); } while (x > 0);
    for (let i = 0; i < stack.length; i++) out.push(stack[i] | (i < stack.length - 1 ? 0x80 : 0));
  }
  return der(0x06, Buffer.from(out));
}
const derSeq = (...parts) => der(0x30, ...parts);
const derSet = (...parts) => der(0x31, ...parts);
const derNull = () => Buffer.from([0x05, 0x00]);
const derUtf8 = s => der(0x0c, Buffer.from(String(s), "utf8"));
const derTime = d => der(0x17, Buffer.from(d.toISOString().replace(/[-:T]/g, "").slice(2, 14) + "Z", "ascii"));
function derExt(oid, critical, valueDer) {
  return derSeq(derOid(oid), ...(critical ? [Buffer.from([0x01, 0x01, 0xff])] : []), der(0x04, valueDer));
}

function buildSelfSignedCert(hostNames, ipv4s) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 0x10001 });
  const serial = crypto.randomBytes(16);
  serial[0] &= 0x7f;
  if (!serial.some(b => b !== 0)) serial[serial.length - 1] = 1;
  const algId = derSeq(derOid("1.2.840.113549.1.1.11"), derNull()); // sha256WithRSAEncryption
  const name = derSeq(
    derSet(derSeq(derOid("2.5.4.10"), derUtf8("Kila Society Local"))),
    derSet(derSeq(derOid("2.5.4.3"), derUtf8("Kila Society Local Server")))
  );
  const now = Date.now();
  const notAfter = new Date(now + 397 * 24 * 60 * 60 * 1000);
  const validity = derSeq(derTime(new Date(now - 24 * 60 * 60 * 1000)), derTime(notAfter));

  const dnsNames = [...new Set([...hostNames, "localhost"].map(s => String(s || "").trim().toLowerCase()).filter(s => /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(s) && !s.includes("..")))];
  const ips = [...new Set(["127.0.0.1", ...ipv4s].filter(x => /^\d{1,3}(\.\d{1,3}){3}$/.test(x) && x.split(".").every(n => Number(n) <= 255)))];
  const sanParts = [
    ...dnsNames.map(d => der(0x82, Buffer.from(d, "ascii"))),
    ...ips.map(ip => der(0x87, Buffer.from(ip.split(".").map(Number)))),
    der(0x87, Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]))
  ];
  const extensions = [
    derExt("2.5.29.19", true, derSeq()), // basicConstraints: CA false
    derExt("2.5.29.15", true, Buffer.from([0x03, 0x02, 0x05, 0xa0])), // keyUsage: digitalSignature + keyEncipherment
    derExt("2.5.29.37", false, derSeq(derOid("1.3.6.1.5.5.7.3.1"))), // extKeyUsage: serverAuth
    derExt("2.5.29.17", false, derSeq(...sanParts)) // subjectAltName
  ];
  const spki = publicKey.export({ type: "spki", format: "der" });
  const tbs = derSeq(
    der(0xa0, derInt(2)),
    derInt(serial),
    algId,
    name,
    validity,
    name,
    spki,
    der(0xa3, derSeq(...extensions))
  );
  const sig = crypto.sign("sha256", tbs, privateKey);
  const certDer = derSeq(tbs, algId, der(0x03, Buffer.concat([Buffer.from([0]), sig])));
  const certPem = "-----BEGIN CERTIFICATE-----\n" + certDer.toString("base64").match(/.{1,64}/g).join("\n") + "\n-----END CERTIFICATE-----\n";
  return { key: privateKey.export({ type: "pkcs8", format: "pem" }), cert: certPem, expiresAt: notAfter.getTime(), dnsNames, ips };
}

const tlsState = { enabled: false, server: null, key: "", cert: "", ips: [] };

function loadManagedCert(forceNew) {
  const lanIps = getLanIPv4s();
  // Extra SANs for cloud/public IPs that are NATed (e.g. the VPS public address).
  const extraIps = String(process.env.KILA_TLS_EXTRA_IPS || "").split(/[\s,]+/)
    .filter(x => /^\d{1,3}(\.\d{1,3}){3}$/.test(x) && x.split(".").every(n => Number(n) <= 255));
  const certIps = [...new Set([...lanIps, ...extraIps])];
  const host = String(os.hostname() || "").replace(/[^A-Za-z0-9.-]/g, "").toLowerCase();
  const wantedIps = [...new Set([...certIps, "127.0.0.1"])].sort();

  // Optional: bring your own certificate (e.g. mkcert / Let's Encrypt)
  if (process.env.KILA_TLS_CERT && process.env.KILA_TLS_KEY) {
    try {
      tlsState.cert = fs.readFileSync(process.env.KILA_TLS_CERT, "utf8");
      tlsState.key = fs.readFileSync(process.env.KILA_TLS_KEY, "utf8");
      tlsState.ips = wantedIps;
      return true;
    } catch (err) {
      console.error("TLS: could not read KILA_TLS_CERT / KILA_TLS_KEY:", err.message);
    }
  }

  const certFile = path.join(TLS_DIR, "cert.pem");
  const keyFile = path.join(TLS_DIR, "key.pem");
  const metaFile = path.join(TLS_DIR, "meta.json");
  try {
    const meta = JSON.parse(fs.readFileSync(metaFile, "utf8"));
    const certPem = fs.readFileSync(certFile, "utf8");
    const keyPem = fs.readFileSync(keyFile, "utf8");
    const fresh = !forceNew && meta && Number(meta.expiresAt) > Date.now() + 7 * 86400000 &&
      Array.isArray(meta.ips) && wantedIps.every(ip => meta.ips.includes(ip));
    if (fresh) {
      tlsState.key = keyPem; tlsState.cert = certPem; tlsState.ips = meta.ips.slice();
      return true;
    }
  } catch {}

  const made = buildSelfSignedCert([host, host ? host + ".local" : ""], certIps);
  fs.mkdirSync(TLS_DIR, { recursive: true });
  fs.writeFileSync(keyFile, made.key, { mode: 0o600 });
  fs.writeFileSync(certFile, made.cert);
  fs.writeFileSync(metaFile, JSON.stringify({ ips: wantedIps, dns: made.dnsNames, createdAt: new Date().toISOString(), expiresAt: made.expiresAt }, null, 2));
  tlsState.key = made.key; tlsState.cert = made.cert; tlsState.ips = wantedIps;
  return true;
}

function printUrls() {
  const ips = getLanIPv4s();
  console.log("Website running at http://localhost:" + PORT);
  console.log("Admin dashboard at http://localhost:" + PORT + "/admin.html");
  if (tlsState.enabled && tlsState.server) {
    console.log("");
    console.log("PHONE / OTHER DEVICES on the same Wi-Fi (HTTPS is required for camera & mic):");
    const httpsSuffix = HTTPS_PORT === 443 ? "" : ":" + HTTPS_PORT;
    if (ips.length) ips.forEach(ip => console.log("   https://" + ip + httpsSuffix + "/community.html"));
    else console.log("   (No Wi-Fi / LAN IPv4 address found yet - connect this PC to Wi-Fi and restart.)");
    console.log("   First visit on the phone: tap Advanced / Show details -> Proceed / Visit this website.");
  } else if (!HTTPS_DISABLED) {
    console.log("WARNING: HTTPS server is not running - phone browsers will block camera & microphone.");
  }
  if (CLOUD_SFU_ENABLED) {
    console.log("");
    console.log("LARGE MEETING ENGINE (LiveKit Cloud) is configured - supports 50+ participants on mobile data.");
    console.log("   SFU: " + CLOUD_SFU_URL);
  } else if (sfuState.enabled) {
    console.log("");
    console.log("LARGE MEETING ENGINE (LiveKit SFU) is running - supports 50+ participants.");
    console.log("   Media ports: TCP " + SFU_TCP_PORT + " + UDP " + SFU_UDP_START + "-" + SFU_UDP_END + " (allow livekit-server.exe in Windows Firewall once).");
  } else if (!SFU_DISABLED) {
    console.log("");
    console.log("Large meeting engine is starting / not available - the site falls back to peer-to-peer calls for small groups.");
  }
  console.log("Keep this window open. Press Ctrl+C to stop.");
  sfuState.printed = true;
}

/* ==================== RTC ICE SERVERS (STUN + OPTIONAL TURN FOR MOBILE DATA) ==================== */
function buildIceServers() {
  const servers = [
    { urls: ["stun:stun.l.google.com:19302", "stun:stun1.l.google.com:19302"] },
    { urls: ["stun:stun.cloudflare.com:3478"] }
  ];
  const turnUrls = String(process.env.KILA_TURN_URLS || process.env.KILA_TURN_URL || "")
    .split(/[\s,]+/).map(s => s.trim()).filter(Boolean);
  if (turnUrls.length) {
    const turn = { urls: turnUrls };
    if (process.env.KILA_TURN_USERNAME) turn.username = process.env.KILA_TURN_USERNAME;
    if (process.env.KILA_TURN_CREDENTIAL) turn.credential = process.env.KILA_TURN_CREDENTIAL;
    servers.push(turn);
  }
  if (process.env.KILA_ICE_SERVERS) {
    try {
      const extra = JSON.parse(process.env.KILA_ICE_SERVERS);
      if (Array.isArray(extra)) servers.push(...extra);
    } catch {}
  }
  return servers;
}
const RTC_ICE_SERVERS = buildIceServers();

/* ==================== BUILT-IN LIVEKIT SFU (50+ PARTICIPANTS) ==================== */
/* Peer-to-peer mesh only scales to ~6-8 phones. For larger assemblies the server launches a local
   LiveKit SFU: every phone uploads ONE stream and the SFU forwards it to all viewers. Signaling is
   tunneled over the existing HTTPS port (3443), so phones only need the media ports allowed. */
const SFU_BIN = path.join(ROOT, "vendor", "livekit", process.platform === "win32" ? "livekit-server.exe" : "livekit-server");
const SFU_DIR = path.join(DATA_DIR, "livekit");
const SFU_PORT = Number(process.env.KILA_SFU_PORT || 7880);
const SFU_TCP_PORT = Number(process.env.KILA_SFU_TCP_PORT || 7881);
const SFU_UDP_START = Number(process.env.KILA_SFU_UDP_START || 50000);
const SFU_UDP_END = Number(process.env.KILA_SFU_UDP_END || 50400);
const SFU_DISABLED = ["0", "off", "false", "no"].includes(String(process.env.KILA_SFU || "").toLowerCase());
const sfuState = { enabled: false, child: null, key: "", secret: "", restarts: 0, stopping: false, lastStart: 0, printed: false };

/* Managed LiveKit Cloud SFU (for hosts without UDP ingress, e.g. Render): set LIVEKIT_URL,
   LIVEKIT_API_KEY and LIVEKIT_API_SECRET. Phones then send media straight to LiveKit Cloud. */
const CLOUD_SFU_URL = String(process.env.LIVEKIT_URL || "").trim().replace(/^http/i, "ws").replace(/\/+$/, "");
const CLOUD_SFU_KEY = String(process.env.LIVEKIT_API_KEY || "").trim();
const CLOUD_SFU_SECRET = String(process.env.LIVEKIT_API_SECRET || "").trim();
const CLOUD_SFU_ENABLED = Boolean(CLOUD_SFU_URL && CLOUD_SFU_KEY && CLOUD_SFU_SECRET);
const sfuReady = () => CLOUD_SFU_ENABLED || sfuState.enabled;

function loadSfuKeys() {
  const f = path.join(SFU_DIR, "keys.json");
  try {
    const j = JSON.parse(fs.readFileSync(f, "utf8"));
    if (j && j.apiKey && j.apiSecret) return j;
  } catch {}
  const keys = { apiKey: "KILA" + crypto.randomBytes(6).toString("hex").toUpperCase(), apiSecret: crypto.randomBytes(32).toString("hex") };
  fs.mkdirSync(SFU_DIR, { recursive: true });
  fs.writeFileSync(f, JSON.stringify(keys, null, 2), { mode: 0o600 });
  return keys;
}
function sfuRoomFor(room, site) {
  const m = (site && site.meeting) || DEFAULT_SITE.meeting;
  const raw = String(m.roomName || "KilaSocietyGeneralAssembly2019").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 48) || "KilaSociety";
  return (room === "committee" ? "committee-" : "all-") + raw;
}
function b64url(buf) {
  return Buffer.from(buf).toString("base64").replace(/=+$/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
function makeLiveKitToken({ identity, name, room, ttlSeconds = 8 * 3600 }) {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "HS256", typ: "JWT" };
  const apiKey = CLOUD_SFU_ENABLED ? CLOUD_SFU_KEY : sfuState.key;
  const apiSecret = CLOUD_SFU_ENABLED ? CLOUD_SFU_SECRET : sfuState.secret;
  const payload = {
    iss: apiKey, sub: identity, name, nbf: now - 5, exp: now + ttlSeconds,
    video: { roomJoin: true, room, canPublish: true, canSubscribe: true, canPublishData: true, canUpdateOwnMetadata: true }
  };
  const h = b64url(JSON.stringify(header));
  const p = b64url(JSON.stringify(payload));
  const sig = b64url(crypto.createHmac("sha256", apiSecret).update(h + "." + p).digest());
  return h + "." + p + "." + sig;
}
function writeSfuConfig(keys) {
  fs.mkdirSync(SFU_DIR, { recursive: true });
  const ips = getLanIPv4s();
  const nodeIp = String(process.env.KILA_SFU_NODE_IP || ips[0] || "");
  const cfg = [
    "port: " + SFU_PORT,
    "bind_addresses:",
    "  - \"127.0.0.1\"",
    "rtc:",
    "  tcp_port: " + SFU_TCP_PORT,
    "  port_range_start: " + SFU_UDP_START,
    "  port_range_end: " + SFU_UDP_END,
    "  use_external_ip: false",
    ...(nodeIp ? ["  node_ip: " + nodeIp] : []),
    "keys:",
    "  " + keys.apiKey + ": \"" + keys.apiSecret + "\"",
    "room:",
    "  auto_create: true",
    "logging:",
    "  level: info"
  ].join("\n") + "\n";
  const cfgFile = path.join(SFU_DIR, "livekit.yaml");
  fs.writeFileSync(cfgFile, cfg);
  return cfgFile;
}
function startSfu() {
  const envNames = Object.keys(process.env).filter(k => /LIVEKIT|KILA_|SFU/i.test(k)).sort();
  console.log("[sfu-config] LIVEKIT_URL=" + (CLOUD_SFU_URL ? "set" : "missing") +
    " LIVEKIT_API_KEY=" + (CLOUD_SFU_KEY ? "set" : "missing") +
    " LIVEKIT_API_SECRET=" + (CLOUD_SFU_SECRET ? "set" : "missing") +
    " KILA_HTTPS=" + (String(process.env.KILA_HTTPS || "").trim() || "missing") +
    " | matching env names: " + (envNames.join(", ") || "none"));
  if (CLOUD_SFU_ENABLED) { console.log("Large meeting engine: LiveKit Cloud (" + CLOUD_SFU_URL + ") - local SFU not needed."); return; }
  if (SFU_DISABLED) { console.log("Large meeting engine disabled (KILA_SFU=off) - peer-to-peer calls only."); return; }
  if (!fs.existsSync(SFU_BIN)) { console.log("Large meeting engine not found at " + SFU_BIN + " - peer-to-peer calls only (small groups)."); return; }
  try {
    // A previously killed Node process may leave its SFU child running and holding the ports.
    try {
      if (process.platform === "win32") require("child_process").execSync("taskkill /IM livekit-server.exe /F", { stdio: "ignore" });
      else require("child_process").execSync("pkill -x livekit-server", { stdio: "ignore" });
    } catch {}
    const keys = loadSfuKeys();
    sfuState.key = keys.apiKey;
    sfuState.secret = keys.apiSecret;
    const cfgFile = writeSfuConfig(keys);
    const out = fs.openSync(path.join(SFU_DIR, "livekit.log"), "a");
    const child = require("child_process").spawn(SFU_BIN, ["--config", cfgFile], { stdio: ["ignore", out, out], windowsHide: true });
    sfuState.child = child;
    sfuState.lastStart = Date.now();
    child.on("spawn", () => {
      sfuState.enabled = true;
      sfuState.restarts = 0;
      if (sfuState.printed) { console.log("Large meeting engine is running (SFU ready)."); }
    });
    child.on("error", (err) => { sfuState.enabled = false; console.error("SFU failed to start:", err.message); });
    child.on("exit", () => {
      sfuState.enabled = false;
      sfuState.child = null;
      if (sfuState.stopping) return;
      if (Date.now() - sfuState.lastStart < 10000) sfuState.restarts++;
      else sfuState.restarts = 0;
      if (sfuState.restarts > 5) { console.error("Large meeting engine keeps crashing - see data/livekit/livekit.log"); return; }
      setTimeout(() => { if (!sfuState.stopping) startSfu(); }, 3000).unref();
    });
  } catch (err) {
    sfuState.enabled = false;
    console.error("SFU setup failed:", err.message);
  }
}
for (const sig of ["exit", "SIGINT", "SIGTERM"]) {
  process.on(sig, () => {
    try { sfuState.stopping = true; if (sfuState.child) sfuState.child.kill(); } catch {}
    if (sig !== "exit") process.exit(0);
  });
}

const DEFAULT_SITE = {
  contact: {
    phone: "0911127716",
    email: "kilasociety00@gmail.com",
    location: "Gerbicho Kila, Ethiopia",
    locationAm: "ገርቢቾ ኪላ፣ ኢትዮጵያ",
    telegramUrl: "https://t.me/"
  },
  meeting: {
    status: "live",
    platform: "Built-in WebRTC",
    roomName: "KilaSocietyGeneralAssembly2019",
    title: "All Members Monthly Assembly",
    titleAm: "የሁሉም አባላት ወርሃዊ ጠቅላላ ስብሰባ",
    schedule: "Last Sunday of the Ethiopian Month · 4:00 PM EAT",
    host: "Kila Society Admin",
    joinUrl: "",
    passcode: "",
    notes: "Join voice, video, or live text chat with all Kila Society members.",
    notesAm: "ከሁሉም የኪላ ማህበር አባላት ጋር በድምፅ፣ በቪዲዮ እና በጽሑፍ ውይይት ይሳተፉ።",
    committeeStatus: "live",
    committeeTitle: "Executive Committee Conference",
    committeeTitleAm: "የሥራ አስፈጻሚ ኮሚቴ ስብሰባ",
    committeeSchedule: "Weekly Committee Check-in",
    committeeNotes: "Private peer-to-peer WebRTC voice and video room for committee members.",
    committeeNotesAm: "ለኮሚቴ አባላት የተዘጋጀ ቀጥተኛ የድምፅና የቪዲዮ ስብሰባ መድረክ።",
    chatLocked: false,
    updatedAt: ""
  }
};

/* ==================== CHAT & WEBRTC SIGNALING STATE ==================== */
const rtcRooms = { all: new Map(), committee: new Map() };

function getChatActor(req, tokenOverride = "") {
  const tok = String(tokenOverride || getMemberToken(req) || getAdminToken(req) || "").trim();
  if (!tok) return null;
  const adm = sessions.get(tok);
  if (adm && Date.now() <= adm.expiresAt) {
    return { id: "admin-" + adm.username, name: "Kila Admin", role: "Admin", isAdmin: true, verified: true };
  }
  const ms = memberSessions.get(tok);
  if (ms && Date.now() <= ms.expiresAt) {
    const members = readJson(FILES.members, []);
    const m = members.find(x => x.id === ms.memberId);
    if (m) {
      return { id: m.id, name: m.name, role: m.role || "Member", isAdmin: false, verified: Boolean(m.verified) };
    }
  }
  return null;
}

function sendSse(res, event, data) {
  try {
    res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
  } catch {}
}

function broadcastRoom(room, event, data, excludePeerId = "") {
  const clients = rtcRooms[room];
  if (!clients) return;
  for (const [pid, client] of clients.entries()) {
    if (excludePeerId && pid === excludePeerId) continue;
    sendSse(client.res, event, data);
  }
}

function roomPeersSummary(room) {
  const clients = rtcRooms[room];
  if (!clients) return [];
  return [...clients.values()].map(c => ({
    peerId: c.peerId,
    actorId: c.actor.id,
    name: c.actor.name,
    role: c.actor.role,
    isAdmin: c.actor.isAdmin,
    verified: c.actor.verified,
    inCall: Boolean(c.inCall),
    media: c.media || "none",
    micMuted: Boolean(c.micMuted),
    camOff: Boolean(c.camOff),
    handRaised: Boolean(c.handRaised),
    presenting: Boolean(c.presenting)
  }));
}

async function handleRequest(req, res) {
  let name;
  let reqUrl;
  try {
    reqUrl = new URL(req.url, "http://localhost");
    name = decodeURIComponent(reqUrl.pathname);
  } catch {
    res.writeHead(400);
    return res.end("Bad request");
  }

  /* ==================== SEND PHONES / LAN BROWSERS TO HTTPS ==================== */
  /* Camera & microphone are blocked on plain http://<ip> in mobile browsers, so when a phone opens
     an HTML page from the LAN over HTTP we redirect it to the HTTPS port with the self-signed cert. */
  if (!req.socket.encrypted && tlsState.enabled && tlsState.server && (req.method === "GET" || req.method === "HEAD")) {
    const rawHost = String(req.headers.host || "");
    const hostOnly = rawHost.replace(/:\d+$/, "").replace(/^\[|\]$/g, "").toLowerCase();
    const loopback = ["localhost", "127.0.0.1", "::1"].includes(hostOnly);
    const wantsHtml = String(req.headers.accept || "").includes("text/html");
    if (hostOnly && !loopback && wantsHtml) {
      const suffix = HTTPS_PORT === 443 ? "" : ":" + HTTPS_PORT;
      const hostForUrl = hostOnly.includes(":") ? "[" + hostOnly + "]" : hostOnly;
      res.writeHead(302, { Location: "https://" + hostForUrl + suffix + (req.url || "/"), "Cache-Control": "no-store" });
      return res.end();
    }
  }

  /* ==================== ADMIN AUTH ==================== */
  if (name === "/api/admin/login" && req.method === "POST") {
    try {
      const b = await readBody(req, 16 * 1024);
      const u = String(b.username || "").trim();
      const p = String(b.password || "");
      const fk = req.socket.remoteAddress, ff = adminFails.get(fk);
      if (ff && ff.n >= 5 && Date.now() - ff.t < 15 * 60 * 1000) return sendJson(res, 429, { error: "Too many attempts. Try again in 15 minutes." });
      if (!verifyAdminCredentials(u, p)) {
        adminFails.set(fk, { n: (ff && Date.now() - ff.t < 15 * 60 * 1000 ? ff.n : 0) + 1, t: Date.now() });
        return sendJson(res, 401, { error: "Invalid username or password" });
      }
      adminFails.delete(fk);
      const adminName = adminUsername();
      const token = crypto.randomBytes(24).toString("hex");
      sessions.set(token, { username: adminName, expiresAt: Date.now() + SESSION_TTL_MS });
      return sendJson(res, 200, { token, username: adminName });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }
  if (name === "/api/staff/login" && req.method === "POST") {
    try {
      const b = await readBody(req, 16 * 1024);
      const u = String(b.username || "").trim().toLowerCase(), p = String(b.password || "");
      const fk = "staff|" + req.socket.remoteAddress, ff = adminFails.get(fk);
      if (ff && ff.n >= 5 && Date.now() - ff.t < 15 * 60 * 1000) return sendJson(res, 429, { error: "Too many attempts. Try again in 15 minutes." });
      const st = readStaff().find(x => x.username === u && x.active !== false);
      if (!st || !verifyPassword(p, st.passwordHash)) {
        adminFails.set(fk, { n: (ff && Date.now() - ff.t < 15 * 60 * 1000 ? ff.n : 0) + 1, t: Date.now() });
        return sendJson(res, 401, { error: "Invalid username or password" });
      }
      adminFails.delete(fk);
      const token = crypto.randomBytes(24).toString("hex");
      staffSessions.set(token, { id: st.id, expiresAt: Date.now() + SESSION_TTL_MS });
      return sendJson(res, 200, { token, role: "staff", name: st.name, roles: st.roles || [] });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }
  if (name === "/api/admin/logout" && req.method === "POST") {
    const token = getAdminToken(req);
    if (token) { sessions.delete(token); staffSessions.delete(token); }
    return sendJson(res, 200, { ok: true });
  }
  if (name === "/api/admin/me" && req.method === "GET") {
    if (isAdmin(req)) return sendJson(res, 200, { authenticated: true, username: adminUsername(), role: "admin", roles: ROLES });
    const st = staffOf(req);
    if (!st) return sendJson(res, 401, { error: "Unauthorized" });
    return sendJson(res, 200, { authenticated: true, username: st.username, name: st.name, role: "staff", roles: st.roles });
  }

  /* ==================== MEMBER ACCOUNTS (SIGN UP / SIGN IN) ==================== */
  if (name === "/api/member/register" && req.method === "POST") {
    try {
      const b = await readBody(req, 32 * 1024);
      const cleanName = String(b.name || "").trim().slice(0, 80);
      const cleanPhone = String(b.phone || "").trim().slice(0, 30);
      const password = String(b.password || "");
      if (cleanName.length < 2) return sendJson(res, 400, { error: "Please enter your name (at least 2 characters)." });
      if (password.length < 4) return sendJson(res, 400, { error: "Password must be at least 4 characters." });

      const members = readJson(FILES.members, []);
      const lowName = cleanName.toLowerCase();
      const phoneKey = normPhone(cleanPhone);

      const taken = members.find(m => m.passwordHash && String(m.name || "").trim().toLowerCase() === lowName);
      if (taken) {
        return sendJson(res, 409, { error: "An account with this name already exists. Please sign in." });
      }

      let member = members.find(m =>
        !m.passwordHash && (
          String(m.name || "").trim().toLowerCase() === lowName ||
          (phoneKey && normPhone(m.phone) === phoneKey)
        )
      );
      const now = new Date().toISOString();
      if (!member) {
        member = {
          id: "mbr-" + Date.now() + "-" + crypto.randomBytes(2).toString("hex"),
          name: cleanName,
          phone: cleanPhone,
          email: "",
          role: "Member",
          verified: false,
          joinStatus: "pending",
          paidMonths: {},
          joinedAt: now,
          note: "Self-registered member account"
        };
        members.unshift(member);
      } else {
        member.name = cleanName;
        if (cleanPhone) member.phone = cleanPhone;
        if (!member.paidMonths) member.paidMonths = {};
      }
      member.passwordHash = hashPassword(password);
      member.accountCreatedAt = now;
      writeJson(FILES.members, members);

      const token = crypto.randomBytes(24).toString("hex");
      memberSessions.set(token, { memberId: member.id, expiresAt: Date.now() + MEMBER_TTL_MS });
      const payments = paymentsForMember(readJson(FILES.payments, []), member);
      return sendJson(res, 201, { token, member: sanitizeMember(member), payments });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }
  if (name === "/api/member/login" && req.method === "POST") {
    try {
      const b = await readBody(req, 16 * 1024);
      const ident = String(b.name || "").trim();
      const password = String(b.password || "");
      const lowIdent = ident.toLowerCase();
      const phoneKey = normPhone(ident);
      const members = readJson(FILES.members, []);
      const member = members.find(m =>
        m.passwordHash && (
          String(m.name || "").trim().toLowerCase() === lowIdent ||
          (phoneKey && phoneKey.length >= 9 && normPhone(m.phone) === phoneKey)
        )
      );
      if (!member || !verifyPassword(password, member.passwordHash)) {
        return sendJson(res, 401, { error: "Invalid name or password." });
      }
      const token = crypto.randomBytes(24).toString("hex");
      memberSessions.set(token, { memberId: member.id, expiresAt: Date.now() + MEMBER_TTL_MS });
      const payments = paymentsForMember(readJson(FILES.payments, []), member);
      return sendJson(res, 200, { token, member: sanitizeMember(member), payments });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }
  if (name === "/api/member/logout" && req.method === "POST") {
    const token = getMemberToken(req);
    if (token) memberSessions.delete(token);
    return sendJson(res, 200, { ok: true });
  }
  if (name === "/api/member/me" && req.method === "GET") {
    const member = getMemberFromReq(req);
    if (!member) return sendJson(res, 401, { error: "Not signed in" });
    const payments = paymentsForMember(readJson(FILES.payments, []), member);
    return sendJson(res, 200, { member: sanitizeMember(member), payments });
  }

  /* ==================== MEMBER CHAT & WEBRTC SIGNALING ==================== */
  if (name === "/api/livekit/token" && req.method === "POST") {
    const actor = getChatActor(req);
    if (!actor) return sendJson(res, 401, { error: "Sign in to join the meeting." });
    if (!sfuReady()) return sendJson(res, 503, { error: "Large meeting server is not running." });
    try {
      const b = await readBody(req, 8 * 1024);
      const roomKey = b.room === "committee" ? "committee" : "all";
      if (!roomAllowed(roomKey, actor)) return sendJson(res, 403, COMMITTEE_ONLY);
      const peerId = String(b.peerId || "").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 32) || crypto.randomBytes(4).toString("hex");
      const site = readJson(FILES.site, DEFAULT_SITE);
      const lkRoom = sfuRoomFor(roomKey, site);
      const identity = (String(actor.id || "member").replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 40) + "-" + peerId).slice(0, 64);
      const token = makeLiveKitToken({ identity, name: String(actor.name || "Member").slice(0, 60), room: lkRoom });
      return sendJson(res, 200, { token, room: lkRoom, identity });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (name === "/api/rtc/config" && req.method === "GET") {
    const actor = getChatActor(req);
    if (!actor) return sendJson(res, 401, { error: "Sign in to load call settings." });
    return sendJson(res, 200, { iceServers: RTC_ICE_SERVERS });
  }

  if (name === "/api/rtc/stream" && req.method === "GET") {
    const room = reqUrl.searchParams.get("room") === "committee" ? "committee" : "all";
    const actor = getChatActor(req, reqUrl.searchParams.get("token") || "");
    if (!actor) return sendJson(res, 401, { error: "Sign in as a member or admin to join." });
    if (!roomAllowed(room, actor)) return sendJson(res, 403, COMMITTEE_ONLY);
    const peerId = String(reqUrl.searchParams.get("peerId") || ("peer-" + crypto.randomBytes(4).toString("hex"))).slice(0, 48);

    res.writeHead(200, {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      "Connection": "keep-alive",
      "X-Accel-Buffering": "no"
    });
    try { req.socket.setTimeout(0); req.socket.setNoDelay(true); } catch {}
    res.write(": connected\n\n");
    const client = { peerId, actor, res, inCall: false, media: "none", micMuted: false, camOff: false, handRaised: false, presenting: false };
    rtcRooms[room].set(peerId, client);

    sendSse(res, "hello", { peerId, room, actor, peers: roomPeersSummary(room) });
    broadcastRoom(room, "peers", { peers: roomPeersSummary(room) });

    let closed = false;
    const ping = setInterval(() => {
      if (closed || res.writableEnded) return cleanup();
      try { res.write(": ping\n\n"); } catch { cleanup(); }
    }, 15000);

    const cleanup = () => {
      if (closed) return;
      closed = true;
      clearInterval(ping);
      if (rtcRooms[room].get(peerId) !== client) return; // replaced by a newer connection from the same tab
      rtcRooms[room].delete(peerId);
      broadcastRoom(room, "peer-left", { peerId });
      broadcastRoom(room, "peers", { peers: roomPeersSummary(room) });
    };
    req.on("close", cleanup);
    res.on("close", cleanup);
    res.on("error", cleanup);
    return;
  }

  if (name === "/api/rtc/signal" && req.method === "POST") {
    const actor = getChatActor(req);
    if (!actor) return sendJson(res, 401, { error: "Unauthorized" });
    try {
      const b = await readBody(req, 64 * 1024);
      const room = b.room === "committee" ? "committee" : "all";
      if (!roomAllowed(room, actor)) return sendJson(res, 403, COMMITTEE_ONLY);
      const from = String(b.from || "").slice(0, 48);
      const to = String(b.to || "").slice(0, 48);
      const type = String(b.type || "").slice(0, 32);
      const client = rtcRooms[room].get(from);

      if (type === "call-join" && client) {
        client.inCall = true;
        client.media = b.media === "video" ? "video" : "voice";
        client.micMuted = Boolean(b.micMuted);
        client.camOff = b.media !== "video" || Boolean(b.camOff);
        client.presenting = false;
        broadcastRoom(room, "peers", { peers: roomPeersSummary(room) });
        broadcastRoom(room, "call-join", { peerId: from, name: actor.name, media: client.media }, from);
        return sendJson(res, 200, { ok: true, peers: roomPeersSummary(room) });
      }
      if (type === "call-leave" && client) {
        client.inCall = false;
        client.media = "none";
        client.handRaised = false;
        client.presenting = false;
        broadcastRoom(room, "peers", { peers: roomPeersSummary(room) });
        broadcastRoom(room, "call-leave", { peerId: from }, from);
        return sendJson(res, 200, { ok: true });
      }
      if (type === "media-state" && client) {
        if (b.media !== undefined) client.media = String(b.media || "voice").slice(0, 16);
        if (typeof b.micMuted === "boolean") client.micMuted = b.micMuted;
        if (typeof b.camOff === "boolean") client.camOff = b.camOff;
        if (typeof b.presenting === "boolean") client.presenting = b.presenting;
        broadcastRoom(room, "peers", { peers: roomPeersSummary(room) });
        return sendJson(res, 200, { ok: true });
      }
      if (type === "hand-toggle" && client) {
        client.handRaised = typeof b.raised === "boolean" ? b.raised : !client.handRaised;
        broadcastRoom(room, "peers", { peers: roomPeersSummary(room) });
        broadcastRoom(room, "hand-toggle", { peerId: from, name: actor.name, raised: client.handRaised });
        return sendJson(res, 200, { ok: true, raised: client.handRaised });
      }
      if (type === "reaction" && client) {
        const allowed = ["👍", "👏", "❤️", "🎉", "😂", "🙏"];
        const emoji = allowed.includes(b.emoji) ? b.emoji : "👍";
        broadcastRoom(room, "reaction", { peerId: from, name: actor.name, emoji });
        return sendJson(res, 200, { ok: true });
      }
      if (to && ["offer", "answer", "ice"].includes(type)) {
        const target = rtcRooms[room].get(to);
        if (target) {
          sendSse(target.res, "signal", { from, fromName: actor.name, type, data: b.data });
        }
        return sendJson(res, 200, { ok: true });
      }
      return sendJson(res, 400, { error: "Invalid signal" });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (name === "/api/chat" && req.method === "GET") {
    const actor = getChatActor(req);
    if (!actor) return sendJson(res, 401, { error: "Sign in to view member chat." });
    const room = reqUrl.searchParams.get("room") === "committee" ? "committee" : "all";
    if (!roomAllowed(room, actor)) return sendJson(res, 403, COMMITTEE_ONLY);
    const allMsgs = readJson(FILES.chat, []);
    const site = readJson(FILES.site, DEFAULT_SITE);
    const msgs = allMsgs.filter(m => (m.room || "all") === room).slice(-120);
    return sendJson(res, 200, {
      room,
      actor,
      chatLocked: Boolean(site.meeting && site.meeting.chatLocked),
      messages: msgs,
      peers: roomPeersSummary(room)
    });
  }

  if (name === "/api/chat" && req.method === "POST") {
    const actor = getChatActor(req);
    if (!actor) return sendJson(res, 401, { error: "Sign in to send messages." });
    try {
      const b = await readBody(req, 16 * 1024);
      const room = b.room === "committee" ? "committee" : "all";
      if (!roomAllowed(room, actor)) return sendJson(res, 403, COMMITTEE_ONLY);
      const text = String(b.text || "").trim().slice(0, 1000);
      if (!text) return sendJson(res, 400, { error: "Message cannot be empty." });

      const site = readJson(FILES.site, DEFAULT_SITE);
      if (!actor.isAdmin && site.meeting && site.meeting.chatLocked) {
        return sendJson(res, 403, { error: "Chat is currently locked by the administrator." });
      }

      const msg = {
        id: "c-" + Date.now() + "-" + crypto.randomBytes(2).toString("hex"),
        room,
        senderId: actor.id,
        senderName: actor.name,
        senderRole: actor.role,
        isAdmin: actor.isAdmin,
        verified: actor.verified,
        text,
        createdAt: new Date().toISOString()
      };
      const allMsgs = readJson(FILES.chat, []);
      allMsgs.push(msg);
      const trimmed = allMsgs.slice(-400);
      writeJson(FILES.chat, trimmed);
      broadcastRoom(room, "chat-msg", msg);
      return sendJson(res, 201, { message: msg });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  /* ==================== PUBLIC READ ENDPOINTS ==================== */
  if (name === "/api/memories" && req.method === "GET") {
    return sendJson(res, 200, readJson(FILES.memories, []));
  }
  if (name === "/api/plans" && req.method === "GET") {
    return sendJson(res, 200, readJson(FILES.plans, []));
  }
  if (name === "/api/announcements" && req.method === "GET") {
    const list = readJson(FILES.announcements, []).slice().sort((a, b) => {
      if (Boolean(b.pinned) !== Boolean(a.pinned)) return Number(Boolean(b.pinned)) - Number(Boolean(a.pinned));
      return String(b.createdAt || "").localeCompare(String(a.createdAt || ""));
    });
    return sendJson(res, 200, list);
  }
  if (name === "/api/site" && req.method === "GET") {
    const site = readJson(FILES.site, DEFAULT_SITE);
    const meeting = Object.assign({}, DEFAULT_SITE.meeting, site.meeting || {});
    // Embedded meet.jit.si is no longer reliable (host login + 5-minute embed limit), so both rooms
    // now use the built-in WebRTC engine. Migrate any previously saved "Jitsi" label automatically.
    if (/jitsi/i.test(String(meeting.platform || ""))) meeting.platform = "Built-in WebRTC";
    return sendJson(res, 200, {
      contact: Object.assign({}, DEFAULT_SITE.contact, site.contact || {}),
      meeting,
      httpsPort: tlsState.enabled ? HTTPS_PORT : 0,
      sfuEnabled: sfuReady(),
      sfuUrl: CLOUD_SFU_ENABLED ? CLOUD_SFU_URL : "",
      sfuPort: SFU_PORT
    });
  }

  /* ==================== JOIN MEMBERSHIP & APPROVAL STATUS ==================== */
  if (name === "/api/join" && req.method === "POST") {
    try {
      const b = await readBody(req, 10 * 1024 * 1024);
      const cleanName = String(b.name || "").trim().slice(0, 80);
      const cleanPhone = String(b.phone || "").trim().slice(0, 30);
      const cleanEmail = String(b.email || "").trim().slice(0, 100);
      const address = String(b.address || "").trim().slice(0, 140);
      const familySummary = String(b.familySummary || "").trim().slice(0, 400);
      const method = String(b.method || "cbe").slice(0, 24);
      const txn = String(b.txn || "").trim().slice(0, 60);
      const amount = Math.max(0, Math.floor(Number(b.amount) || 0));
      const agreed = b.agreedToRules === true;
      const m = typeof b.receiptData === "string" && b.receiptData.match(/^data:image\/(png|jpeg|jpg|webp|gif);base64,([A-Za-z0-9+/=]+)$/);

      if (!agreed) return sendJson(res, 400, { error: "Please read and accept the community rules first." });
      if (cleanName.length < 2 || cleanPhone.replace(/\D/g, "").length < 9) {
        return sendJson(res, 400, { error: "Please enter your full name and a valid phone number." });
      }
      if (amount < 200) return sendJson(res, 400, { error: "First payment must be at least 200 ETB." });
      if (method !== "cash" && txn.length > 0 && txn.length < 3) return sendJson(res, 400, { error: "Transaction number must be at least 3 characters when provided." });
      if (!m) return sendJson(res, 400, { error: "Please upload an image of your payment receipt." });

      const ext = m[1] === "jpeg" ? "jpg" : m[1];
      const filename = "receipt-" + Date.now() + "-" + crypto.randomBytes(3).toString("hex") + "." + ext;
      fs.mkdirSync(UPLOADS_DIR, { recursive: true });
      fs.writeFileSync(path.join(UPLOADS_DIR, filename), Buffer.from(m[2], "base64"));

      const now = new Date().toISOString();
      const applicationId = "KSM-" + Date.now().toString().slice(-6);
      const members = readJson(FILES.members, []);
      const key = normPhone(cleanPhone);
      let member = members.find(x => (key && normPhone(x.phone) === key));
      if (!member) {
        member = {
          id: "mbr-" + Date.now() + "-" + crypto.randomBytes(2).toString("hex"),
          joinedAt: now
        };
        members.unshift(member);
      }
      Object.assign(member, {
        applicationId,
        name: cleanName,
        phone: cleanPhone,
        email: cleanEmail,
        address,
        familySummary,
        role: member.role || "Member",
        verified: false,
        joinStatus: "pending",
        agreedToRules: true,
        agreedAt: now,
        firstPaymentAmount: amount,
        paymentMethod: method,
        txn,
        receiptImage: "uploads/" + filename,
        note: member.verified ? member.note : "New membership application awaiting approval"
      });
      writeJson(FILES.members, members);

      const payments = readJson(FILES.payments, []);
      const ethYear = Number(b.year) || 2019;
      payments.push({
        id: "p-join-" + Date.now() + "-" + crypto.randomBytes(2).toString("hex"),
        source: "join",
        memberId: member.id,
        year: ethYear,
        months: [Number.isInteger(Number(b.month)) ? Number(b.month) : 0],
        amount,
        extra: 0,
        method,
        txn,
        name: cleanName,
        phone: cleanPhone,
        thumb: b.thumbData && /^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(b.thumbData) ? b.thumbData : "",
        status: "pending",
        note: "Membership Registration + 1st Payment (" + applicationId + ")",
        createdAt: now
      });
      writeJson(FILES.payments, payments);

      const gmail = readJson(FILES.gmail, { enabled: false, user: "", appPassword: "", to: "" });
      const site = readJson(FILES.site, DEFAULT_SITE);
      const targetEmail = (gmail.to || gmail.user || (site.contact && site.contact.email) || "").trim();
      let gmailStatus = "not-configured";
      let gmailError = "";
      if (gmail.enabled && gmail.user && gmail.appPassword && targetEmail) {
        const body = [
          `New Membership Application & First Payment Receipt`,
          `--------------------------------------------------`,
          `Application ID: ${applicationId}`,
          `Name: ${cleanName}`,
          `Phone: ${cleanPhone}`,
          `Email: ${cleanEmail || "-"}`,
          `Address: ${address || "-"}`,
          `Family Members: ${familySummary || "-"}`,
          `First Payment: ${amount} ETB via ${method.toUpperCase()}`,
          `Transaction ID: ${txn || "Not provided"}`,
          `Rules Accepted: Yes (${now})`,
          ``,
          `Open the Admin Dashboard (http://localhost:${PORT}/admin.html) under "Members & Payments" to approve this member.`,
          `Their receipt image is attached to this email.`
        ].join("\n");
        try {
          await sendGmailSmtp({
            user: gmail.user,
            appPassword: gmail.appPassword,
            to: targetEmail,
            replyTo: cleanEmail,
            subject: `[Kila Society] New Member Receipt (${applicationId}) - ${cleanName}`,
            body,
            attachment: {
              filename,
              contentType: "image/" + ext,
              base64: m[2]
            }
          });
          gmailStatus = "sent";
        } catch (err) {
          gmailStatus = "failed";
          gmailError = err.message;
        }
      }

      const msgs = readJson(FILES.messages, []);
      msgs.unshift({
        id: "msg-" + Date.now() + "-" + crypto.randomBytes(2).toString("hex"),
        name: cleanName,
        phone: cleanPhone,
        email: cleanEmail,
        requestType: "join",
        message: `Membership Application (${applicationId}) · First payment ${amount} ETB (${method}) · Txn: ${txn || "-"} · Receipt: uploads/${filename}`,
        status: "new",
        gmailStatus,
        gmailError,
        createdAt: now
      });
      writeJson(FILES.messages, msgs);

      member.gmailStatus = gmailStatus;
      writeJson(FILES.members, members);

      return sendJson(res, 201, {
        ok: true,
        applicationId,
        gmailStatus,
        targetEmail,
        member: {
          id: member.id,
          applicationId,
          name: member.name,
          phone: member.phone,
          joinStatus: member.joinStatus,
          verified: member.verified,
          firstPaymentAmount: member.firstPaymentAmount,
          receiptImage: member.receiptImage,
          joinedAt: member.joinedAt
        }
      });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }
  if (name === "/api/join/status" && req.method === "GET") {
    const appId = String(reqUrl.searchParams.get("id") || "").trim();
    const phoneKey = normPhone(reqUrl.searchParams.get("phone") || "");
    if (!appId && !phoneKey) return sendJson(res, 400, { error: "Provide an application ID or phone number." });
    const members = readJson(FILES.members, []);
    const m = members.find(x => (appId && x.applicationId === appId) || (phoneKey && normPhone(x.phone) === phoneKey));
    if (!m) return sendJson(res, 404, { found: false, error: "Application not found" });
    return sendJson(res, 200, {
      found: true,
      applicationId: m.applicationId || m.id,
      name: m.name,
      phone: m.phone,
      joinStatus: m.joinStatus || (m.verified ? "approved" : "pending"),
      verified: Boolean(m.verified),
      memberNo: m.memberNo || "",
      firstPaymentAmount: m.firstPaymentAmount || 0,
      receiptImage: m.receiptImage || "",
      note: m.note || "",
      verifiedAt: m.verifiedAt || "",
      joinedAt: m.joinedAt || ""
    });
  }

  /* ==================== CONTACT US (CALLS & COMMENTS -> GMAIL) ==================== */
  if (name === "/api/contact" && req.method === "POST") {
    try {
      const b = await readBody(req, 64 * 1024);
      const cleanName = String(b.name || "").trim().slice(0, 80);
      const cleanPhone = String(b.phone || "").trim().slice(0, 30);
      const cleanEmail = String(b.email || "").trim().slice(0, 100);
      const requestType = ["call", "comment", "join"].includes(b.requestType) ? b.requestType : "comment";
      const messageText = String(b.message || "").trim().slice(0, 1500);
      if (cleanName.length < 2 || (cleanPhone.replace(/\D/g, "").length < 7 && !cleanEmail) || (requestType !== "call" && messageText.length < 3)) {
        return sendJson(res, 400, { error: "Please provide your name, phone/email, and details." });
      }
      const entry = {
        id: "msg-" + Date.now() + "-" + crypto.randomBytes(2).toString("hex"),
        name: cleanName,
        phone: cleanPhone,
        email: cleanEmail,
        requestType,
        message: messageText || "Callback requested from Kila Society website.",
        status: "new",
        gmailStatus: "not-configured",
        gmailError: "",
        createdAt: new Date().toISOString()
      };

      const gmail = readJson(FILES.gmail, { enabled: false, user: "", appPassword: "", to: "" });
      if (gmail.enabled && gmail.user && gmail.appPassword) {
        const label = requestType === "call" ? "Call Request" : requestType === "join" ? "Join Inquiry" : "Comment / Message";
        const body = [
          `New ${label} from Kila Society Website`,
          `----------------------------------------`,
          `Name: ${entry.name}`,
          `Phone: ${entry.phone || "-"}`,
          `Email: ${entry.email || "-"}`,
          `Type: ${label}`,
          `Date: ${entry.createdAt}`,
          ``,
          `Message:`,
          entry.message
        ].join("\n");
        try {
          await sendGmailSmtp({
            user: gmail.user,
            appPassword: gmail.appPassword,
            to: gmail.to || gmail.user,
            replyTo: cleanEmail,
            subject: `[Kila Society] ${label} from ${entry.name}`,
            body
          });
          entry.gmailStatus = "sent";
        } catch (err) {
          entry.gmailStatus = "failed";
          entry.gmailError = err.message;
        }
      }

      const list = readJson(FILES.messages, []);
      list.unshift(entry);
      writeJson(FILES.messages, list);
      return sendJson(res, 201, { ok: true, id: entry.id, gmailStatus: entry.gmailStatus });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  /* ==================== PAYMENTS (MEMBER + TREASURER + ADMIN) ==================== */
  if (name === "/api/payments/summary" && req.method === "GET") {
    const list = readJson(FILES.payments, []);
    const year = Number(reqUrl.searchParams.get("year"));
    const month = Number(reqUrl.searchParams.get("month"));
    const ids = (reqUrl.searchParams.get("ids") || "").split(",").map(s => s.trim()).filter(Boolean);
    const idSet = new Set(ids);
    const paidMembers = new Set(
      list
        .filter(p => p.status === "approved" && (!year || p.year === year) && (Number.isNaN(month) || (Array.isArray(p.months) && p.months.includes(month))))
        .map(p => normPhone(p.phone) || p.name || p.id)
    );
    const mine = ids.length ? list.filter(p => idSet.has(p.id)) : [];
    return sendJson(res, 200, { paidThisMonth: paidMembers.size, memberTarget: MEMBER_TARGET, mine });
  }
  if (name === "/api/payments" && req.method === "GET") {
    if (!can(req, "payments") && (req.headers["x-treasurer-code"] || "") !== TREASURER_CODE) {
      return sendJson(res, 401, { error: "Unauthorized" });
    }
    return sendJson(res, 200, { payments: readJson(FILES.payments, []) });
  }
  if (name === "/api/payments" && req.method === "POST") {
    try {
      const b = await readBody(req, 8 * 1024 * 1024);
      const signedMember = getMemberFromReq(req);
      const months = Array.isArray(b.months) ? [...new Set(b.months.map(Number).filter(n => Number.isInteger(n) && n >= 0 && n < 12))].sort((a, z) => a - z) : [];
      const cleanName = String(b.name || (signedMember && signedMember.name) || "").trim().slice(0, 60);
      const cleanPhone = String(b.phone || (signedMember && signedMember.phone) || "").trim().slice(0, 20);
      if (!months.length || cleanName.length < 2 || (!signedMember && cleanPhone.replace(/\D/g, "").length < 9)) {
        return sendJson(res, 400, { error: "Invalid payment details" });
      }
      const thumb = typeof b.thumb === "string" && /^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(b.thumb) ? b.thumb : "";
      let receiptImage = "";
      const rm = typeof b.receiptData === "string" && b.receiptData.match(/^data:image\/(png|jpeg|jpg|webp|gif);base64,([A-Za-z0-9+/=]+)$/);
      if (rm) {
        const ext = rm[1] === "jpeg" ? "jpg" : rm[1];
        const fname = "pay-" + Date.now() + "-" + crypto.randomBytes(3).toString("hex") + "." + ext;
        fs.mkdirSync(UPLOADS_DIR, { recursive: true });
        fs.writeFileSync(path.join(UPLOADS_DIR, fname), Buffer.from(rm[2], "base64"));
        receiptImage = "uploads/" + fname;
      }

      const list = readJson(FILES.payments, []);
      const payment = {
        id: String(b.id || ("p" + Date.now())).slice(0, 40),
        memberId: signedMember ? signedMember.id : "",
        year: Number.isInteger(Number(b.year)) ? Number(b.year) : 2019,
        months,
        amount: Math.max(0, Math.floor(Number(b.amount) || 0)),
        extra: Math.max(0, Math.floor(Number(b.extra) || 0)),
        method: String(b.method || "cbe").slice(0, 24),
        txn: String(b.txn || "").trim().slice(0, 40),
        name: cleanName,
        phone: cleanPhone,
        thumb,
        receiptImage,
        status: "pending",
        createdAt: new Date().toISOString()
      };
      list.push(payment);
      writeJson(FILES.payments, list);
      if (!signedMember) upsertMemberFromPayment(cleanName, cleanPhone);
      return sendJson(res, 201, { payment });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }
  if (name === "/api/payments" && req.method === "PATCH") {
    if (!can(req, "payments") && (req.headers["x-treasurer-code"] || "") !== TREASURER_CODE) {
      return sendJson(res, 401, { error: "Unauthorized" });
    }
    try {
      const b = await readBody(req, 64 * 1024);
      const status = b.status === "approved" || b.status === "rejected" ? b.status : "";
      if (!b.id || !status) return sendJson(res, 400, { error: "Invalid update" });
      const list = readJson(FILES.payments, []);
      const p = list.find(x => x.id === b.id);
      if (!p) return sendJson(res, 404, { error: "Payment not found" });
      p.status = status;
      p.decidedAt = new Date().toISOString();
      if (status === "approved") {
        if (!p.no) {
          const n = list.filter(x => x.no && x.year === p.year).length + 1;
          p.no = "KS-" + p.year + "-" + String(n).padStart(4, "0");
        }
        p.note = "";
        const members = readJson(FILES.members, []);
        const key = normPhone(p.phone);
        const m = members.find(x => (p.memberId && x.id === p.memberId) || (key && normPhone(x.phone) === key) || String(x.name || "").toLowerCase() === String(p.name || "").toLowerCase());
        if (m) {
          mergePaidMonths(m, p.year, p.months);
          if (b.verifyMember) {
            m.verified = true;
            m.joinStatus = "approved";
            m.verifiedAt = new Date().toISOString();
          }
          writeJson(FILES.members, members);
        }
      } else {
        p.note = String(b.note || "Please check the details and send again.").slice(0, 160);
      }
      writeJson(FILES.payments, list);
      return sendJson(res, 200, { payment: p });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  /* ==================== ADMIN PROTECTED ROUTES ==================== */
  if (name.startsWith("/api/admin/")) {
    if (!isAdmin(req) && !(name === "/api/admin/members" && can(req, "members"))) return sendJson(res, 401, { error: "Unauthorized" });

    // Admin username & password change (admin only)
    if (name === "/api/admin/credentials" && req.method === "POST") {
      try {
        const b = await readBody(req, 16 * 1024);
        const fk = "cred|" + req.socket.remoteAddress, ff = adminFails.get(fk);
        if (ff && ff.n >= 5 && Date.now() - ff.t < 15 * 60 * 1000) return sendJson(res, 429, { error: "Too many attempts. Try again in 15 minutes." });
        // 403 (not 401) so a wrong current password does not trigger the dashboard's session-expired logout.
        if (!verifyAdminPassword(b.currentPassword)) {
          adminFails.set(fk, { n: (ff && Date.now() - ff.t < 15 * 60 * 1000 ? ff.n : 0) + 1, t: Date.now() });
          return sendJson(res, 403, { error: "Current password is incorrect." });
        }
        const oldName = adminUsername();
        const newUsername = b.username === undefined ? oldName : String(b.username || "").trim();
        if (!ADMIN_USER_RE.test(newUsername)) return sendJson(res, 400, { error: "Username: 3-30 letters, numbers, dot, dash or underscore." });
        const newPassword = String(b.newPassword || "");
        if (newPassword && (newPassword.length < 8 || WEAK_ADMIN_PASSES.includes(newPassword))) {
          return sendJson(res, 400, { error: "New password must be 8+ characters and not a default/weak password." });
        }
        const usernameChanged = newUsername.toLowerCase() !== oldName.toLowerCase();
        if (!usernameChanged && !newPassword) return sendJson(res, 400, { error: "Enter a new username or a new password." });
        if (usernameChanged && readStaff().some(x => String(x.username || "").toLowerCase() === newUsername.toLowerCase())) {
          return sendJson(res, 409, { error: "That username is already used by a staff account." });
        }
        const rec = readAdminRecord();
        const passwordHash = newPassword ? hashPassword(newPassword) : (rec ? rec.passwordHash : hashPassword(ADMIN_PASS));
        writeJson(ADMIN_FILE, { username: newUsername, passwordHash, updatedAt: new Date().toISOString() });
        adminFails.delete(fk);
        // Sign out every other admin session, then keep this browser signed in with a fresh token.
        sessions.clear();
        const newToken = crypto.randomBytes(24).toString("hex");
        sessions.set(newToken, { username: newUsername, expiresAt: Date.now() + SESSION_TTL_MS });
        return sendJson(res, 200, { ok: true, token: newToken, username: newUsername });
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }

    // Staff accounts (admin only)
    if (name === "/api/admin/staff") {
      const list = () => readStaff().map(({ passwordHash, ...x }) => x);
      try {
        if (req.method === "GET") return sendJson(res, 200, { staff: list() });
        if (req.method === "POST") {
          const b = await readBody(req, 16 * 1024), staff = readStaff();
          const username = String(b.username || "").trim().toLowerCase(), nm = String(b.name || "").trim().slice(0, 60), roles = cleanRoles(b.roles);
          if (!/^[a-z0-9._-]{3,30}$/.test(username) || username === adminUsername().toLowerCase()) return sendJson(res, 400, { error: "Username: 3-30 letters or numbers, and not the admin name." });
          if (nm.length < 2 || String(b.password || "").length < 8 || !roles.length) return sendJson(res, 400, { error: "Give a name, a role, and a password of 8+ characters." });
          if (staff.some(x => x.username === username)) return sendJson(res, 409, { error: "This username is already used." });
          staff.push({ id: "stf-" + Date.now() + "-" + crypto.randomBytes(2).toString("hex"), name: nm, username, roles, active: true, passwordHash: hashPassword(b.password), createdAt: new Date().toISOString() });
          writeStaff(staff);
          return sendJson(res, 201, { staff: list() });
        }
        if (req.method === "PATCH") {
          const b = await readBody(req, 16 * 1024), staff = readStaff(), st = staff.find(x => x.id === b.id);
          if (!st) return sendJson(res, 404, { error: "Staff member not found." });
          if (b.roles !== undefined) { const r = cleanRoles(b.roles); if (!r.length) return sendJson(res, 400, { error: "Keep at least one role, or disable the account." }); st.roles = r; }
          if (typeof b.active === "boolean") st.active = b.active;
          if (b.password !== undefined) { if (String(b.password).length < 8) return sendJson(res, 400, { error: "Password must be 8+ characters." }); st.passwordHash = hashPassword(b.password); }
          writeStaff(staff);
          return sendJson(res, 200, { staff: list() });
        }
        if (req.method === "DELETE") {
          const id = reqUrl.searchParams.get("id");
          writeStaff(readStaff().filter(x => x.id !== id));
          return sendJson(res, 200, { staff: list() });
        }
      } catch (err) { return sendJson(res, 400, { error: err.message }); }
    }

    // 1. Memories upload & delete
    if (name === "/api/admin/memories" && req.method === "POST") {
      try {
        const b = await readBody(req, 10 * 1024 * 1024);
        const title = String(b.title || "").trim().slice(0, 120);
        const titleAm = String(b.titleAm || "").trim().slice(0, 120);
        const caption = String(b.caption || "").trim().slice(0, 600);
        const captionAm = String(b.captionAm || "").trim().slice(0, 600);
        const category = ["founding", "volunteering", "community"].includes(String(b.category).toLowerCase()) ? String(b.category).toLowerCase() : "community";
        const date = String(b.date || "").trim().slice(0, 40);
        const m = typeof b.imageData === "string" && b.imageData.match(/^data:image\/(png|jpeg|jpg|webp|gif);base64,([A-Za-z0-9+/=]+)$/);
        if ((!title && !titleAm) || !m) {
          return sendJson(res, 400, { error: "Title and a valid image file (JPG, PNG, WEBP, GIF) are required." });
        }
        const ext = m[1] === "jpeg" ? "jpg" : m[1];
        const filename = "mem-" + Date.now() + "-" + crypto.randomBytes(3).toString("hex") + "." + ext;
        fs.mkdirSync(UPLOADS_DIR, { recursive: true });
        fs.writeFileSync(path.join(UPLOADS_DIR, filename), Buffer.from(m[2], "base64"));

        const list = readJson(FILES.memories, []);
        const item = {
          id: "mem-" + Date.now(),
          title: title || titleAm,
          titleAm: titleAm || title,
          caption: caption || captionAm,
          captionAm: captionAm || caption,
          category,
          date: date || "2019 E.C.",
          image: "uploads/" + filename,
          uploadedBy: adminUsername()
        };
        list.unshift(item);
        writeJson(FILES.memories, list);
        return sendJson(res, 201, { memory: item });
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }
    if (name === "/api/admin/memories" && req.method === "DELETE") {
      const id = reqUrl.searchParams.get("id");
      const list = readJson(FILES.memories, []);
      const target = list.find(x => x.id === id);
      if (!target) return sendJson(res, 404, { error: "Memory not found" });
      const next = list.filter(x => x.id !== id);
      writeJson(FILES.memories, next);
      if (target.image && target.image.startsWith("uploads/") && target.image !== "uploads/founding-gathering.jpg") {
        const imgPath = path.join(UPLOADS_DIR, path.basename(target.image));
        if (imgPath.startsWith(UPLOADS_DIR + path.sep) && fs.existsSync(imgPath)) {
          try { fs.unlinkSync(imgPath); } catch {}
        }
      }
      return sendJson(res, 200, { ok: true });
    }

    // 2. Plans CRUD
    if (name === "/api/admin/plans" && req.method === "POST") {
      try {
        const b = await readBody(req, 64 * 1024);
        const title = String(b.title || "").trim().slice(0, 140);
        const titleAm = String(b.titleAm || "").trim().slice(0, 140);
        if (!title && !titleAm) return sendJson(res, 400, { error: "Plan title is required." });
        const status = ["planned", "in-progress", "completed"].includes(b.status) ? b.status : "planned";
        const plan = {
          id: "plan-" + Date.now() + "-" + crypto.randomBytes(2).toString("hex"),
          title: title || titleAm,
          titleAm: titleAm || title,
          date: String(b.date || "").trim().slice(0, 50) || "Upcoming",
          status,
          details: String(b.details || "").trim().slice(0, 500),
          detailsAm: String(b.detailsAm || "").trim().slice(0, 500)
        };
        const list = readJson(FILES.plans, []);
        list.unshift(plan);
        writeJson(FILES.plans, list);
        return sendJson(res, 201, { plan });
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }
    if (name === "/api/admin/plans" && req.method === "PATCH") {
      try {
        const b = await readBody(req, 64 * 1024);
        const list = readJson(FILES.plans, []);
        const p = list.find(x => x.id === b.id);
        if (!p) return sendJson(res, 404, { error: "Plan not found" });
        if (["planned", "in-progress", "completed"].includes(b.status)) p.status = b.status;
        if (b.title !== undefined) p.title = String(b.title).trim().slice(0, 140);
        if (b.titleAm !== undefined) p.titleAm = String(b.titleAm).trim().slice(0, 140);
        if (b.date !== undefined) p.date = String(b.date).trim().slice(0, 50);
        if (b.details !== undefined) p.details = String(b.details).trim().slice(0, 500);
        if (b.detailsAm !== undefined) p.detailsAm = String(b.detailsAm).trim().slice(0, 500);
        writeJson(FILES.plans, list);
        return sendJson(res, 200, { plan: p });
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }
    if (name === "/api/admin/plans" && req.method === "DELETE") {
      const id = reqUrl.searchParams.get("id");
      const list = readJson(FILES.plans, []);
      const next = list.filter(x => x.id !== id);
      if (next.length === list.length) return sendJson(res, 404, { error: "Plan not found" });
      writeJson(FILES.plans, next);
      return sendJson(res, 200, { ok: true });
    }

    // 3. Members verification & directory
    if (name === "/api/admin/members" && req.method === "GET") {
      const members = readJson(FILES.members, []);
      const payments = readJson(FILES.payments, []);
      return sendJson(res, 200, { members: enrichMembers(members, payments) });
    }
    if (name === "/api/admin/members" && req.method === "POST") {
      try {
        const b = await readBody(req, 32 * 1024);
        const cleanName = String(b.name || "").trim().slice(0, 80);
        const cleanPhone = String(b.phone || "").trim().slice(0, 30);
        if (cleanName.length < 2 || cleanPhone.replace(/\D/g, "").length < 7) {
          return sendJson(res, 400, { error: "Member name and phone are required." });
        }
        const members = readJson(FILES.members, []);
        const member = {
          id: "mbr-" + Date.now() + "-" + crypto.randomBytes(2).toString("hex"),
          name: cleanName,
          phone: cleanPhone,
          email: String(b.email || "").trim().slice(0, 100),
          role: String(b.role || "Member").trim().slice(0, 40) || "Member",
          verified: Boolean(b.verified),
          verifiedAt: b.verified ? new Date().toISOString() : "",
          joinedAt: new Date().toISOString(),
          note: String(b.note || "").trim().slice(0, 200)
        };
        members.unshift(member);
        writeJson(FILES.members, members);
        return sendJson(res, 201, { member });
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }
    if (name === "/api/admin/members" && req.method === "PATCH") {
      try {
        const b = await readBody(req, 32 * 1024);
        const members = readJson(FILES.members, []);
        const m = members.find(x => x.id === b.id);
        if (!m) return sendJson(res, 404, { error: "Member not found" });
        const now = new Date().toISOString();

        if (b.joinStatus === "approved" || b.verified === true) {
          m.verified = true;
          m.joinStatus = "approved";
          m.verifiedAt = now;
          if (!m.memberNo) {
            const count = members.filter(x => x.memberNo).length + 1;
            m.memberNo = "KS-M-" + String(count).padStart(4, "0");
          }
          if (b.note !== undefined) m.note = String(b.note).trim().slice(0, 200);
          else m.note = "Approved full member";

          const payments = readJson(FILES.payments, []);
          let pChanged = false;
          payments.forEach(p => {
            if (p.memberId === m.id && p.status === "pending") {
              p.status = "approved";
              p.decidedAt = now;
              if (!p.no) {
                const n = payments.filter(x => x.no && x.year === p.year).length + 1;
                p.no = "KS-" + p.year + "-" + String(n).padStart(4, "0");
              }
              p.note = "";
              mergePaidMonths(m, p.year, p.months);
              pChanged = true;
            }
          });
          if (pChanged) writeJson(FILES.payments, payments);

          const gmail = readJson(FILES.gmail, { enabled: false, user: "", appPassword: "", to: "" });
          if (gmail.enabled && gmail.user && gmail.appPassword && m.email) {
            sendGmailSmtp({
              user: gmail.user,
              appPassword: gmail.appPassword,
              to: m.email,
              subject: "Welcome to Kila Society — You are now our member!",
              body: `Dear ${m.name},\n\nCongratulations! Your first payment receipt has been verified and approved by the Kila Society administrator.\n\nYou are now our official member!\nMember No: ${m.memberNo}\nApplication ID: ${m.applicationId || m.id}\n\nThank you for joining Gerbicho Kila Family Mutual Aid Society.`
            }).catch(() => {});
          }
        } else if (b.joinStatus === "rejected" || b.verified === false) {
          m.verified = false;
          if (b.joinStatus === "rejected") m.joinStatus = "rejected";
          else if (!m.joinStatus || m.joinStatus === "approved") m.joinStatus = "pending";
          m.verifiedAt = "";
          if (b.note !== undefined) m.note = String(b.note).trim().slice(0, 200);
          if (b.joinStatus === "rejected") {
            const payments = readJson(FILES.payments, []);
            let pChanged = false;
            payments.forEach(p => {
              if (p.memberId === m.id && p.status === "pending") {
                p.status = "rejected";
                p.decidedAt = now;
                p.note = m.note || "Please check your receipt and submit again.";
                pChanged = true;
              }
            });
            if (pChanged) writeJson(FILES.payments, payments);
          }
        }

        if (b.toggleMonth && Number.isInteger(Number(b.toggleMonth.year)) && Number.isInteger(Number(b.toggleMonth.month))) {
          const yrNum = Number(b.toggleMonth.year);
          const yr = String(yrNum);
          const mo = Number(b.toggleMonth.month);
          if (mo >= 0 && mo < 12) {
            if (!m.paidMonths || typeof m.paidMonths !== "object") m.paidMonths = {};
            const payments = readJson(FILES.payments, []);
            const set = new Set(Array.isArray(m.paidMonths[yr]) ? m.paidMonths[yr] : []);
            if (b.toggleMonth.paid) {
              set.add(mo);
            } else {
              set.delete(mo);
              let pChanged = false;
              const key = normPhone(m.phone);
              const lowName = String(m.name || "").trim().toLowerCase();
              payments.forEach(p => {
                const belongs = (p.memberId && p.memberId === m.id) || (key && normPhone(p.phone) === key) || (lowName && String(p.name || "").trim().toLowerCase() === lowName);
                if (belongs && p.year === yrNum && p.status === "approved" && Array.isArray(p.months) && p.months.includes(mo)) {
                  p.months = p.months.filter(x => x !== mo);
                  pChanged = true;
                }
              });
              if (pChanged) writeJson(FILES.payments, payments);
            }
            m.paidMonths[yr] = [...set].sort((a, z) => a - z);
          }
        }
        if (b.setYearMonths && Number.isInteger(Number(b.setYearMonths.year)) && Array.isArray(b.setYearMonths.months)) {
          const yr = String(Number(b.setYearMonths.year));
          if (!m.paidMonths || typeof m.paidMonths !== "object") m.paidMonths = {};
          m.paidMonths[yr] = [...new Set(b.setYearMonths.months.map(Number).filter(n => Number.isInteger(n) && n >= 0 && n < 12))].sort((a, z) => a - z);
        }

        if (b.role !== undefined) m.role = String(b.role).trim().slice(0, 40);
        if (b.note !== undefined && b.verified === undefined && !b.joinStatus) m.note = String(b.note).trim().slice(0, 200);
        writeJson(FILES.members, members);
        return sendJson(res, 200, { member: sanitizeMember(m) });
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }
    if (name === "/api/admin/members" && req.method === "DELETE") {
      const id = reqUrl.searchParams.get("id");
      const list = readJson(FILES.members, []);
      const next = list.filter(x => x.id !== id);
      if (next.length === list.length) return sendJson(res, 404, { error: "Member not found" });
      writeJson(FILES.members, next);
      return sendJson(res, 200, { ok: true });
    }

    // 4. Meeting platform & site contact info
    if (name === "/api/admin/meeting" && req.method === "POST") {
      try {
        const b = await readBody(req, 32 * 1024);
        const site = readJson(FILES.site, DEFAULT_SITE);
        const joinUrl = String(b.joinUrl || "").trim().slice(0, 300);
        if (joinUrl && !/^https?:\/\//i.test(joinUrl)) {
          return sendJson(res, 400, { error: "Meeting link must start with http:// or https://" });
        }
        const cur = site.meeting || DEFAULT_SITE.meeting;
        site.meeting = {
          status: ["live", "scheduled", "offline"].includes(b.status) ? b.status : "scheduled",
          platform: (() => { const p = String(b.platform || cur.platform || "Built-in WebRTC").trim().slice(0, 60) || "Built-in WebRTC"; return /jitsi/i.test(p) ? "Built-in WebRTC" : p; })(),
          roomName: String(b.roomName || cur.roomName || "KilaSocietyGeneralAssembly2019").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 64) || "KilaSocietyGeneralAssembly2019",
          title: String(b.title || "").trim().slice(0, 140),
          titleAm: String(b.titleAm || "").trim().slice(0, 140),
          schedule: String(b.schedule || "").trim().slice(0, 100),
          host: String(b.host || "").trim().slice(0, 80),
          joinUrl,
          passcode: String(b.passcode || "").trim().slice(0, 60),
          notes: String(b.notes || "").trim().slice(0, 400),
          notesAm: String(b.notesAm || "").trim().slice(0, 400),
          committeeStatus: ["live", "scheduled", "offline"].includes(b.committeeStatus) ? b.committeeStatus : (cur.committeeStatus || "live"),
          committeeTitle: String(b.committeeTitle !== undefined ? b.committeeTitle : (cur.committeeTitle || "")).trim().slice(0, 140),
          committeeTitleAm: String(b.committeeTitleAm !== undefined ? b.committeeTitleAm : (cur.committeeTitleAm || "")).trim().slice(0, 140),
          committeeSchedule: String(b.committeeSchedule !== undefined ? b.committeeSchedule : (cur.committeeSchedule || "")).trim().slice(0, 100),
          committeeNotes: String(b.committeeNotes !== undefined ? b.committeeNotes : (cur.committeeNotes || "")).trim().slice(0, 400),
          committeeNotesAm: String(b.committeeNotesAm !== undefined ? b.committeeNotesAm : (cur.committeeNotesAm || "")).trim().slice(0, 400),
          chatLocked: Boolean(b.chatLocked),
          updatedAt: new Date().toISOString()
        };
        writeJson(FILES.site, site);
        broadcastRoom("all", "site-updated", { meeting: site.meeting });
        broadcastRoom("committee", "site-updated", { meeting: site.meeting });
        return sendJson(res, 200, { meeting: site.meeting });
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }
    if (name === "/api/admin/chat" && req.method === "DELETE") {
      const id = reqUrl.searchParams.get("id");
      const allMsgs = readJson(FILES.chat, []);
      const target = allMsgs.find(x => x.id === id);
      if (!target) return sendJson(res, 404, { error: "Chat message not found" });
      const next = allMsgs.filter(x => x.id !== id);
      writeJson(FILES.chat, next);
      broadcastRoom(target.room || "all", "chat-del", { id });
      return sendJson(res, 200, { ok: true });
    }
    if (name === "/api/admin/site" && req.method === "POST") {
      try {
        const b = await readBody(req, 32 * 1024);
        const site = readJson(FILES.site, DEFAULT_SITE);
        const telegramUrl = String(b.telegramUrl || "").trim().slice(0, 300);
        if (telegramUrl && !/^https?:\/\//i.test(telegramUrl)) {
          return sendJson(res, 400, { error: "Telegram URL must start with http:// or https://" });
        }
        site.contact = {
          phone: String(b.phone || "").trim().slice(0, 60),
          email: String(b.email || "").trim().slice(0, 120),
          location: String(b.location || "").trim().slice(0, 120),
          locationAm: String(b.locationAm || "").trim().slice(0, 120),
          telegramUrl
        };
        writeJson(FILES.site, site);
        return sendJson(res, 200, { contact: site.contact });
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }

    // 5. Contact messages & Gmail configuration
    if (name === "/api/admin/messages" && req.method === "GET") {
      const messages = readJson(FILES.messages, []);
      const gmail = readJson(FILES.gmail, { enabled: false, user: "", appPassword: "", to: "" });
      return sendJson(res, 200, {
        messages,
        gmail: {
          enabled: Boolean(gmail.enabled),
          user: gmail.user || "",
          to: gmail.to || "",
          hasPassword: Boolean(gmail.appPassword)
        }
      });
    }
    if (name === "/api/admin/messages" && req.method === "PATCH") {
      try {
        const b = await readBody(req, 32 * 1024);
        const list = readJson(FILES.messages, []);
        const msg = list.find(x => x.id === b.id);
        if (!msg) return sendJson(res, 404, { error: "Message not found" });
        if (["new", "called", "replied"].includes(b.status)) msg.status = b.status;
        if (b.adminNote !== undefined) msg.adminNote = String(b.adminNote).trim().slice(0, 300);
        writeJson(FILES.messages, list);
        return sendJson(res, 200, { message: msg });
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }
    if (name === "/api/admin/messages" && req.method === "DELETE") {
      const id = reqUrl.searchParams.get("id");
      const list = readJson(FILES.messages, []);
      const next = list.filter(x => x.id !== id);
      if (next.length === list.length) return sendJson(res, 404, { error: "Message not found" });
      writeJson(FILES.messages, next);
      return sendJson(res, 200, { ok: true });
    }
    if (name === "/api/admin/gmail" && req.method === "POST") {
      try {
        const b = await readBody(req, 16 * 1024);
        const current = readJson(FILES.gmail, { enabled: false, user: "", appPassword: "", to: "" });
        const next = {
          enabled: Boolean(b.enabled),
          user: String(b.user || "").trim().slice(0, 120),
          to: String(b.to || b.user || "").trim().slice(0, 120),
          appPassword: String(b.appPassword || "").trim() ? String(b.appPassword).replace(/\s+/g, "").slice(0, 64) : (current.appPassword || "")
        };
        writeJson(FILES.gmail, next);
        return sendJson(res, 200, {
          gmail: { enabled: next.enabled, user: next.user, to: next.to, hasPassword: Boolean(next.appPassword) }
        });
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }
    if (name === "/api/admin/gmail/test" && req.method === "POST") {
      try {
        const b = await readBody(req, 16 * 1024);
        const current = readJson(FILES.gmail, { enabled: false, user: "", appPassword: "", to: "" });
        const user = String(b.user || current.user || "").trim();
        const to = String(b.to || current.to || user).trim();
        const appPassword = String(b.appPassword || "").trim() ? String(b.appPassword).replace(/\s+/g, "") : current.appPassword;
        await sendGmailSmtp({
          user,
          appPassword,
          to,
          subject: "[Kila Society] Gmail connection verified",
          body: "Your Kila Society admin dashboard is connected to Gmail. Contact requests, call requests, and comments will be delivered here."
        });
        return sendJson(res, 200, { ok: true });
      } catch (err) {
        return sendJson(res, 502, { error: err.message });
      }
    }

    // 6. Announcements CRUD
    if (name === "/api/admin/announcements" && req.method === "POST") {
      try {
        const b = await readBody(req, 64 * 1024);
        const title = String(b.title || "").trim().slice(0, 140);
        const titleAm = String(b.titleAm || "").trim().slice(0, 140);
        const body = String(b.body || "").trim().slice(0, 2000);
        const bodyAm = String(b.bodyAm || "").trim().slice(0, 2000);
        if ((!title && !titleAm) || (!body && !bodyAm)) {
          return sendJson(res, 400, { error: "Announcement title and message are required." });
        }
        const category = ["urgent", "meeting", "event", "general"].includes(String(b.category).toLowerCase()) ? String(b.category).toLowerCase() : "general";
        const item = {
          id: "ann-" + Date.now() + "-" + crypto.randomBytes(2).toString("hex"),
          title: title || titleAm,
          titleAm: titleAm || title,
          body: body || bodyAm,
          bodyAm: bodyAm || body,
          category,
          pinned: Boolean(b.pinned),
          eventDate: String(b.eventDate || "").trim().slice(0, 60) || "2019 E.C.",
          location: String(b.location || "").trim().slice(0, 100),
          locationAm: String(b.locationAm || "").trim().slice(0, 100),
          postedBy: adminUsername(),
          createdAt: new Date().toISOString()
        };
        const list = readJson(FILES.announcements, []);
        list.unshift(item);
        writeJson(FILES.announcements, list);
        return sendJson(res, 201, { announcement: item });
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }
    if (name === "/api/admin/announcements" && req.method === "PATCH") {
      try {
        const b = await readBody(req, 64 * 1024);
        const list = readJson(FILES.announcements, []);
        const item = list.find(x => x.id === b.id);
        if (!item) return sendJson(res, 404, { error: "Announcement not found" });
        if (typeof b.pinned === "boolean") item.pinned = b.pinned;
        if (b.category && ["urgent", "meeting", "event", "general"].includes(String(b.category).toLowerCase())) item.category = String(b.category).toLowerCase();
        if (b.title !== undefined) item.title = String(b.title).trim().slice(0, 140);
        if (b.titleAm !== undefined) item.titleAm = String(b.titleAm).trim().slice(0, 140);
        if (b.body !== undefined) item.body = String(b.body).trim().slice(0, 2000);
        if (b.bodyAm !== undefined) item.bodyAm = String(b.bodyAm).trim().slice(0, 2000);
        writeJson(FILES.announcements, list);
        return sendJson(res, 200, { announcement: item });
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }
    if (name === "/api/admin/announcements" && req.method === "DELETE") {
      const id = reqUrl.searchParams.get("id");
      const list = readJson(FILES.announcements, []);
      const next = list.filter(x => x.id !== id);
      if (next.length === list.length) return sendJson(res, 404, { error: "Announcement not found" });
      writeJson(FILES.announcements, next);
      return sendJson(res, 200, { ok: true });
    }

    return sendJson(res, 404, { error: "Admin endpoint not found" });
  }

  /* ==================== STATIC FILES ==================== */
  if (name.includes("\0")) {
    res.writeHead(400);
    return res.end("Bad request");
  }
  let safeName;
  try {
    safeName = path.posix.normalize("/" + name.replace(/\\/g, "/")).replace(/^\/+/, "/");
  } catch {
    res.writeHead(400);
    return res.end("Bad request");
  }
  const safeLower = safeName.toLowerCase();
  // Never serve server code, env secrets, private data files, or the TLS private key over HTTP(S).
  if (
    PROTECTED_STATIC.has(safeLower) ||
    safeLower.startsWith("/data/tls") ||
    safeLower.startsWith("/data/livekit") ||
    safeLower.startsWith("/vendor") ||
    ["/server.js", "/kila.env", "/start-local.bat", "/allow-firewall.bat"].includes(safeLower)
  ) {
    res.writeHead(403);
    return res.end("Forbidden");
  }
  name = safeName === "/" ? "/index.html" : safeName;
  const isUpload = name.startsWith("/uploads/");
  const file = isUpload ? path.join(UPLOADS_DIR, path.basename(name)) : path.join(ROOT, name);
  const fileRoot = isUpload ? UPLOADS_DIR : ROOT;
  if (!file.startsWith(fileRoot + path.sep)) {
    res.writeHead(403);
    return res.end("Forbidden");
  }
  fs.readFile(file, (err, data) => {
    if (err) {
      res.writeHead(404);
      return res.end("Page not found");
    }
    res.writeHead(200, { "Content-Type": TYPES[path.extname(file).toLowerCase()] || "application/octet-stream" });
    res.end(data);
  });
}

/* ==================== HTTP + HTTPS SERVERS ==================== */
const server = http.createServer(handleRequest);

server.on("error", (err) => {
  console.error("Could not start the server:", err.message);
  process.exit(1);
});

let httpsServer = null;
if (!HTTPS_DISABLED) {
  try {
    loadManagedCert(false);
    httpsServer = https.createServer({ key: tlsState.key, cert: tlsState.cert }, handleRequest);
    tlsState.server = httpsServer;
    httpsServer.on("tlsClientError", () => {}); // ignore scanners / rejected handshakes
    // Tunnel the browser's LiveKit WebSocket (wss://<host>:3443 -> /rtc...) to the local SFU, so
    // phones reuse the already-allowed HTTPS port instead of needing another open port.
    httpsServer.on("upgrade", (req, socket, head) => {
      if (!sfuState.enabled) { try { socket.destroy(); } catch {} return; }
      const upstream = require("net").connect(SFU_PORT, "127.0.0.1", () => {
        const lines = [`${req.method} ${req.url} HTTP/${req.httpVersion}`];
        for (let i = 0; i < req.rawHeaders.length; i += 2) {
          const k = req.rawHeaders[i];
          const v = req.rawHeaders[i + 1];
          if (String(k).toLowerCase() === "host") lines.push(`Host: 127.0.0.1:${SFU_PORT}`);
          else lines.push(`${k}: ${v}`);
        }
        upstream.write(lines.join("\r\n") + "\r\n\r\n");
        if (head && head.length) upstream.write(head);
        upstream.pipe(socket);
        socket.pipe(upstream);
      });
      upstream.on("error", () => { try { socket.destroy(); } catch {} });
      socket.on("error", () => { try { upstream.destroy(); } catch {} });
    });
    httpsServer.on("error", (err) => {
      console.error("HTTPS server could not start on port " + HTTPS_PORT + ": " + err.message);
      console.error("Phones will not get camera/mic access without HTTPS. Close the program using that port or set KILA_HTTPS_PORT.");
      tlsState.enabled = false;
      tlsState.server = null;
      httpsServer = null;
    });
    httpsServer.listen(HTTPS_PORT, HOST, () => {
      tlsState.enabled = true;
      printUrls();
    });
    // If the PC's Wi-Fi IP changes (DHCP renewal / network switch), renew the certificate so the
    // phone can keep using the https://<new-ip>:<port> address without a name mismatch.
    const renewTimer = setInterval(() => {
      if (!tlsState.server || process.env.KILA_TLS_CERT) return;
      const wanted = [...new Set([...getLanIPv4s(), "127.0.0.1"])].sort();
      if (wanted.every(ip => tlsState.ips.includes(ip))) return;
      try {
        loadManagedCert(true);
        tlsState.server.setSecureContext({ key: tlsState.key, cert: tlsState.cert });
        console.log("Wi-Fi IP address changed - HTTPS certificate renewed.");
        printUrls();
      } catch (err) {
        console.error("Could not renew HTTPS certificate:", err.message);
      }
    }, 60000);
    renewTimer.unref();
  } catch (err) {
    console.error("HTTPS setup failed:", err.message);
  }
}

startSfu();

server.listen(PORT, HOST, () => {
  if (!tlsState.server) printUrls();
  if (process.platform === "win32" && !process.env.KILA_NO_OPEN) require("child_process").exec("start http://localhost:" + PORT);
});
