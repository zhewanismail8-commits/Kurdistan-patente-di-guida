import express from "express";
import session from "express-session";
import SQLiteStoreFactory from "connect-sqlite3";
import Database from "better-sqlite3";
import helmet from "helmet";
import { rateLimit } from "express-rate-limit";
import {
  randomBytes,
  scrypt as scryptCallback,
  timingSafeEqual
} from "node:crypto";
import { promisify } from "node:util";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scrypt = promisify(scryptCallback);
const app = express();
const folder = path.dirname(fileURLToPath(import.meta.url));
const db = new Database(path.join(folder, "security.sqlite"));
const SQLiteStore = SQLiteStoreFactory(session);

if (!process.env.SESSION_SECRET ||
    process.env.SESSION_SECRET.length < 32) {
  throw new Error("SESSION_SECRET is required.");
}

if (!process.env.ADMIN_SETUP_KEY ||
    process.env.ADMIN_SETUP_KEY.length < 24) {
  throw new Error("ADMIN_SETUP_KEY is required.");
}

app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));

app.use(session({
  store: new SQLiteStore({
    db: "sessions.sqlite",
    dir: folder
  }),
  name: "kp_admin_session",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    maxAge: 20 * 60 * 1000
  }
}));

const loginLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 8,
  standardHeaders: true,
  legacyHeaders: false
});

const setupLimit = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 3
});

db.exec(`
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at TEXT NOT NULL,
  event TEXT NOT NULL,
  ip TEXT
);
`);

const get = db.prepare(
  "SELECT value FROM settings WHERE key=?"
);

const save = db.prepare(`
INSERT INTO settings(key,value)
VALUES(?,?)
ON CONFLICT(key)
DO UPDATE SET value=excluded.value
`);

const log = db.prepare(`
INSERT INTO audit(at,event,ip)
VALUES(?,?,?)
`);

function clientIP(req) {
  return String(req.socket.remoteAddress || "").slice(0, 80);
}

function audit(req, event) {
  log.run(new Date().toISOString(), event, clientIP(req));
}

function configured() {
  return Boolean(
    get.get("login_hash") &&
    get.get("second_hash")
  );
}

async function hashCode(code) {
  const salt = randomBytes(16);
  const result = await scrypt(code, salt, 64);
  return salt.toString("hex") + ":" +
    Buffer.from(result).toString("hex");
}

async function verifyCode(code, stored) {
  if (!stored || !stored.includes(":")) return false;

  const [salt, hash] = stored.split(":");
  const expected = Buffer.from(hash, "hex");

  const result = await scrypt(
    code,
    Buffer.from(salt, "hex"),
    expected.length
  );

  const actual = Buffer.from(result);

  return expected.length === actual.length &&
    timingSafeEqual(expected, actual);
}

async function sendWhatsAppAlert(event, ip) {
  const {
    WA_TOKEN,
    WA_PHONE_NUMBER_ID,
    WA_TO,
    WA_TEMPLATE_NAME
  } = process.env;

  if (!WA_TOKEN || !WA_PHONE_NUMBER_ID ||
      !WA_TO || !WA_TEMPLATE_NAME) return;

  try {
    await fetch(
      `https://graph.facebook.com/v21.0/${WA_PHONE_NUMBER_ID}/messages`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${WA_TOKEN}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          messaging_product: "whatsapp",
          to: WA_TO,
          type: "template",
          template: {
            name: WA_TEMPLATE_NAME,
            language: { code: "it" },
            components: [{
              type: "body",
              parameters: [
                { type: "text", text: event },
                { type: "text", text: ip || "unknown" }
              ]
            }]
          }
        })
      }
    );
  } catch (error) {
    console.error("WhatsApp alert error:", error.message);
  }
}

function requireAdmin(req, res, next) {
  if (req.session.admin === true) return next();
  return res.status(401).json({ ok: false });
}

app.get("/health", (req, res) => {
  res.json({ ok: true });
});

app.get("/api/admin/status", (req, res) => {
  res.json({
    configured: configured(),
    authenticated: req.session.admin === true
  });
});

app.post("/api/admin/setup", setupLimit, async (req, res) => {
  const { setupKey, loginCode, secondCode } = req.body || {};

  if (configured()) {
    return res.status(409).json({ error: "Already configured." });
  }

  if (setupKey !== process.env.ADMIN_SETUP_KEY) {
    audit(req, "setup_failed");
    await sendWhatsAppAlert("Failed setup attempt", clientIP(req));
    return res.status(403).json({ error: "Invalid setup key." });
  }

  if (!/^\d{6}$/.test(loginCode || "") ||
      !/^\d{6}$/.test(secondCode || "") ||
      loginCode === secondCode) {
    return res.status(400).json({
      error: "Use two different six-digit codes."
    });
  }

  save.run("login_hash", await hashCode(loginCode));
  save.run("second_hash", await hashCode(secondCode));

  req.session.admin = true;
  audit(req, "setup_success");

  await sendWhatsAppAlert("Admin setup completed", clientIP(req));

  res.json({ ok: true });
});

app.post("/api/admin/login", loginLimit, async (req, res) => {
  const { loginCode, secondCode } = req.body || {};

  if (!configured()) {
    return res.status(428).json({
      error: "Initial setup required."
    });
  }

  const first = /^\d{6}$/.test(loginCode || "") &&
    await verifyCode(loginCode, get.get("login_hash").value);

  const second = /^\d{6}$/.test(secondCode || "") &&
    await verifyCode(secondCode, get.get("second_hash").value);

  if (!first || !second) {
    audit(req, "login_failed");
    await sendWhatsAppAlert("Failed admin login", clientIP(req));
    return res.status(401).json({ error: "Wrong codes." });
  }

  req.session.regenerate(async error => {
    if (error) {
      return res.status(500).json({ error: "Session error." });
    }

    req.session.admin = true;
    audit(req, "login_success");
    await sendWhatsAppAlert("Successful admin login", clientIP(req));

    res.json({ ok: true });
  });
});

app.post("/api/admin/change-codes", requireAdmin, async (req, res) => {
  const {
    currentLoginCode,
    currentSecondCode,
    newLoginCode,
    newSecondCode
  } = req.body || {};

  const first = await verifyCode(
    currentLoginCode || "",
    get.get("login_hash").value
  );

  const second = await verifyCode(
    currentSecondCode || "",
    get.get("second_hash").value
  );

  if (!first || !second) {
    return res.status(403).json({ error: "Wrong current codes." });
  }

  if (!/^\d{6}$/.test(newLoginCode || "") ||
      !/^\d{6}$/.test(newSecondCode || "") ||
      newLoginCode === newSecondCode) {
    return res.status(400).json({ error: "Invalid new codes." });
  }

  save.run("login_hash", await hashCode(newLoginCode));
  save.run("second_hash", await hashCode(newSecondCode));

  audit(req, "codes_changed");
  await sendWhatsAppAlert("Admin codes changed", clientIP(req));

  res.json({ ok: true });
});

app.post("/api/admin/logout", requireAdmin, (req, res) => {
  audit(req, "logout");
  req.session.destroy(() => res.json({ ok: true }));
});

app.get("/api/admin/audit", requireAdmin, (req, res) => {
  const events = db.prepare(
    "SELECT at,event,ip FROM audit ORDER BY id DESC LIMIT 100"
  ).all();

  res.json({ events });
});

const port = Number(process.env.PORT || 3000);

app.listen(port, () => {
  console.log("Kurdistan patente API running on port " + port);
});

'use strict';

const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');

const app = express();
app.disable('x-powered-by');
app.use(helmet());
app.use(express.json({ limit: '10kb' }));

// تەنها دۆمەینی وێبسایتەکەت لێرە ڕێگەپێبدە
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN;

app.use(cors({
  origin: FRONTEND_ORIGIN,
  methods: ['GET', 'POST'],
  allowedHeaders: ['Content-Type'],
  credentials: true
}));

const PORT = process.env.PORT || 3000;
const LOGIN_CODE = process.env.ADMIN_LOGIN_CODE;
const SECURITY_CODE = process.env.ADMIN_SECURITY_CODE;
const SESSION_SECRET = process.env.SESSION_SECRET;

// پێویستە هەر دوو کۆدەکە ٦ ژمارە بن
function validSetup() {
  return (
    /^\d{6}$/.test(LOGIN_CODE || '') &&
    /^\d{6}$/.test(SECURITY_CODE || '') &&
    typeof SESSION_SECRET === 'string' &&
    SESSION_SECRET.length >= 32
  );
}

if (!validSetup()) {
  console.error('ERROR: Set ADMIN_LOGIN_CODE, ADMIN_SECURITY_CODE and SESSION_SECRET.');
  process.exit(1);
}

const safeEqual = (a, b) => {
  const x = Buffer.from(String(a || ''));
  const y = Buffer.from(String(b || ''));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

function sign(value) {
  return crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(value)
    .digest('hex');
}

function createSession() {
  const payload = JSON.stringify({
    admin: true,
    expires: Date.now() + 8 * 60 * 60 * 1000
  });

  const data = Buffer.from(payload).toString('base64url');
  return `${data}.${sign(data)}`;
}

function verifySession(token) {
  if (!token || typeof token !== 'string') return false;

  const parts = token.split('.');
  if (parts.length !== 2) return false;

  const [data, signature] = parts;
  if (!safeEqual(signature, sign(data))) return false;

  try {
    const session = JSON.parse(
      Buffer.from(data, 'base64url').toString('utf8')
    );

    return session.admin === true && session.expires > Date.now();
  } catch {
    return false;
  }
}

function getCookie(req, name) {
  const cookies = (req.headers.cookie || '').split(';');
  const item = cookies.find(c => c.trim().startsWith(name + '='));
  return item ? decodeURIComponent(item.trim().slice(name.length + 1)) : '';
}

function requireAdmin(req, res, next) {
  const token = getCookie(req, 'kp_admin_session');

  if (!verifySession(token)) {
    return res.status(401).json({ ok: false, message: 'Unauthorized' });
  }

  next();
}

// ئاگادارکردنەوەی WhatsApp Business ـەکەت
async function sendWhatsAppAlert(status, ip) {
  const token = process.env.WHATSAPP_TOKEN;
  const phoneId = process.env.WHATSAPP_PHONE_NUMBER_ID;
  const recipient = process.env.ALERT_WHATSAPP_TO;
  const template = process.env.WHATSAPP_TEMPLATE_NAME;

  if (!token || !phoneId || !recipient || !template) {
    console.log('WhatsApp alert not configured.');
    return;
  }

  try {
    const response = await fetch(
      `https://graph.facebook.com/v22.0/${phoneId}/messages`,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          messaging_product: 'whatsapp',
          to: recipient,
          type: 'template',
          template: {
            name: template,
            language: { code: 'en' },
            components: [{
              type: 'body',
              parameters: [
                { type: 'text', text: status },
                { type: 'text', text: new Date().toISOString() }
              ]
            }]
          }
        })
      }
    );

    if (!response.ok) {
      console.error('WhatsApp alert failed:', response.status);
    }
  } catch (error) {
    console.error('WhatsApp alert error:', error.message);
  }
}

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: {
    ok: false,
    message: 'هەوڵی زۆر دراوە. تکایە دواتر هەوڵ بدەرەوە.'
  }
});

// چوونەژوورەوەی بەڕێوەبەر
app.post('/api/admin/login', loginLimiter, async (req, res) => {
  const { loginCode, securityCode } = req.body || {};
  const ip = req.ip || 'unknown';

  const firstOK = safeEqual(loginCode, LOGIN_CODE);
  const secondOK = safeEqual(securityCode, SECURITY_CODE);

  if (!firstOK || !secondOK) {
    console.warn('Failed admin login:', new Date().toISOString(), ip);
    await sendWhatsAppAlert('FAILED ADMIN LOGIN', ip);

    return res.status(401).json({
      ok: false,
      message: 'کۆدەکان هەڵەن.'
    });
  }

  const session = createSession();

  res.setHeader('Set-Cookie',
    `kp_admin_session=${encodeURIComponent(session)}; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=28800`
  );

  console.log('Successful admin login:', new Date().toISOString(), ip);
  await sendWhatsAppAlert('SUCCESSFUL ADMIN LOGIN', ip);

  return res.json({ ok: true, message: 'چوونەژوورەوە سەرکەوتوو بوو.' });
});

// پشکنینی دۆخی چوونەژوورەوە
app.get('/api/admin/me', requireAdmin, (req, res) => {
  res.json({ ok: true, admin: true });
});

// چوونەدەرەوە
app.post('/api/admin/logout', (req, res) => {
  res.setHeader('Set-Cookie',
    'kp_admin_session=; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=0'
  );

  res.json({ ok: true });
});

// پشکنینی تەندروستی سێرڤەر
app.get('/api/health', (req, res) => {
  res.json({ ok: true, service: 'Kurdistan patente API' });
});

app.listen(PORT, () => {
  console.log(`Kurdistan patente server running on port ${PORT}`);
});

{
  "name": "kurdistan-patente-server",
  "version": "1.0.0",
  "private": true,
  "description": "Kurdistan patente admin security API",
  "main": "server.js",
  "scripts": {
    "start": "node server.js"
  },
  "engines": {
    "node": ">=20"
  },
  "dependencies": {
    "cors": "^2.8.5",
    "express": "^5.1.0",
    "express-rate-limit": "^8.1.0",
    "helmet": "^8.1.0"
  }
}

services:
  - type: web
    name: kurdistan-patente-api
    runtime: node
    plan: free
    buildCommand: npm install
    startCommand: npm start
    healthCheckPath: /api/health
    envVars:
      - key: NODE_ENV
        value: production
      - key: FRONTEND_ORIGIN
        sync: false
      - key: ADMIN_LOGIN_CODE
        sync: false
      - key: ADMIN_SECURITY_CODE
        sync: false
      - key: SESSION_SECRET
        sync: false
      - key: WHATSAPP_TOKEN
        sync: false
      - key: WHATSAPP_PHONE_NUMBER_ID
        sync: false
      - key: ALERT_WHATSAPP_TO
        sync: false
      - key: WHATSAPP_TEMPLATE_NAME
        sync: false
