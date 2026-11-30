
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
import fs from "node:fs";

const app = express();
const scrypt = promisify(scryptCallback);
const SQLiteStore = SQLiteStoreFactory(session);

const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = process.env.DATA_DIR || "./data";
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN;

if (!process.env.SESSION_SECRET ||
    process.env.SESSION_SECRET.length < 32) {
  throw new Error("SESSION_SECRET must be at least 32 characters.");
}

if (!process.env.ADMIN_SETUP_KEY ||
    process.env.ADMIN_SETUP_KEY.length < 24) {
  throw new Error("ADMIN_SETUP_KEY must be at least 24 characters.");
}

if (!FRONTEND_ORIGIN) {
  throw new Error("FRONTEND_ORIGIN is required.");
}

fs.mkdirSync(DATA_DIR, { recursive: true });

const db = new Database(path.join(DATA_DIR, "security.sqlite"));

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

app.disable("x-powered-by");
app.set("trust proxy", 1);

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "20kb" }));

// ڕێگەدان تەنها بە وێبسایتی فەرمی
app.use((req, res, next) => {
  const origin = req.headers.origin;

  if (origin && origin === FRONTEND_ORIGIN) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Vary", "Origin");
    res.setHeader(
      "Access-Control-Allow-Headers",
      "Content-Type"
    );
    res.setHeader(
      "Access-Control-Allow-Methods",
      "GET, POST, OPTIONS"
    );
  }

  if (req.method === "OPTIONS") {
    return res.sendStatus(
      origin === FRONTEND_ORIGIN ? 204 : 403
    );
  }

  if (origin && origin !== FRONTEND_ORIGIN) {
    return res.status(403).json({ error: "Origin not allowed." });
  }

  next();
});

app.use(session({
  store: new SQLiteStore({
    db: "sessions.sqlite",
    dir: DATA_DIR
  }),
  name: "kp_admin_session",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: true,
    sameSite: "none",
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

function clientIP(req) {
  return String(req.ip || "unknown").slice(0, 80);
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
    WA_TEMPLATE_NAME,
    WA_TEMPLATE_LANGUAGE
  } = process.env;

  if (!WA_TOKEN || !WA_PHONE_NUMBER_ID ||
      !WA_TO || !WA_TEMPLATE_NAME) return;

  try {
    const response = await fetch(
      `https://graph.facebook.com/v22.0/${WA_PHONE_NUMBER_ID}/messages`,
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
            language: {
              code: WA_TEMPLATE_LANGUAGE || "en"
            },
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

    if (!response.ok) {
      console.error("WhatsApp alert failed:", response.status);
    }
  } catch (error) {
    console.error("WhatsApp alert error:", error.message);
  }
}

function requireAdmin(req, res, next) {
  if (req.session.admin === true) return next();

  return res.status(401).json({ ok: false });
}

// پشکنینی تەندروستی سێرڤەر
app.get("/api/health", (req, res) => {
  res.json({
    ok: true,
    service: "Kurdistan patente API"
  });
});

// پشکنینی دۆخی بەڕێوەبەر
app.get("/api/admin/status", (req, res) => {
  res.json({
    configured: configured(),
    authenticated: req.session.admin === true
  });
});

app.get("/api/admin/me", (req, res) => {
  res.json({
    ok: req.session.admin === true,
    admin: req.session.admin === true
  });
});

// دانانی دوو کۆدی سەرەتایی
app.post("/api/admin/setup", setupLimit, async (req, res) => {
  const { setupKey, loginCode, secondCode } = req.body || {};

  if (configured()) {
    return res.status(409).json({
      error: "Already configured."
    });
  }

  if (setupKey !== process.env.ADMIN_SETUP_KEY) {
    audit(req, "setup_failed");
    await sendWhatsAppAlert(
      "Failed setup attempt",
      clientIP(req)
    );
    return res.status(403).json({
      error: "Invalid setup key."
    });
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

  await sendWhatsAppAlert(
    "Admin setup completed",
    clientIP(req)
  );

  res.json({ ok: true });
});

// چوونەژوورەوە
app.post("/api/admin/login", loginLimit, async (req, res) => {
  const { loginCode } = req.body || {};
  const secondCode =
    req.body?.secondCode || req.body?.securityCode;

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
    await sendWhatsAppAlert(
      "Failed admin login",
      clientIP(req)
    );

    return res.status(401).json({
      ok: false,
      error: "Wrong codes."
    });
  }

  req.session.regenerate(async error => {
    if (error) {
      return res.status(500).json({
        error: "Session error."
      });
    }

    req.session.admin = true;
    audit(req, "login_success");

    await sendWhatsAppAlert(
      "Successful admin login",
      clientIP(req)
    );

    res.json({ ok: true });
  });
});

// گۆڕینی دوو کۆدی بەڕێوەبەر
app.post(
  "/api/admin/change-codes",
  requireAdmin,
  async (req, res) => {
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
      return res.status(403).json({
        error: "Wrong current codes."
      });
    }

    if (!/^\d{6}$/.test(newLoginCode || "") ||
        !/^\d{6}$/.test(newSecondCode || "") ||
        newLoginCode === newSecondCode) {
      return res.status(400).json({
        error: "Invalid new codes."
      });
    }

    save.run("login_hash", await hashCode(newLoginCode));
    save.run("second_hash", await hashCode(newSecondCode));

    audit(req, "codes_changed");

    await sendWhatsAppAlert(
      "Admin codes changed",
      clientIP(req)
    );

    res.json({ ok: true });
  }
);

// چوونەدەرەوە
app.post("/api/admin/logout", requireAdmin, (req, res) => {
  audit(req, "logout");

  req.session.destroy(() => {
    res.clearCookie("kp_admin_session", {
      httpOnly: true,
      secure: true,
      sameSite: "none",
      path: "/"
    });

    res.json({ ok: true });
  });
});

// تۆماری هەوڵەکانی چوونەژوورەوە
app.get("/api/admin/audit", requireAdmin, (req, res) => {
  const events = db.prepare(
    "SELECT at,event,ip FROM audit ORDER BY id DESC LIMIT 100"
  ).all();

  res.json({ events });
});

app.listen(PORT, () => {
  console.log(
    "Kurdistan patente API running on port " + PORT
  );
});
