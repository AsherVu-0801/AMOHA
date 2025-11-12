// Amoha API — Clean V5.2 (final, fixed)
require("dotenv").config();

const express = require("express");
const cors = require("cors");
const morgan = require("morgan");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcrypt");
const { OpenAI } = require("openai");
const { Pool } = require("pg");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");

// ---------- Config ----------
const PORT = Number(process.env.PORT || 8787);
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

const JWT_SECRET = process.env.JWT_SECRET || "dev_secret_change_me";
const ACCESS_TTL_MIN = parseInt(process.env.ACCESS_TTL_MIN || "15", 10);
const REFRESH_TTL_DAYS = parseInt(process.env.REFRESH_TTL_DAYS || "30", 10);

// ---------- Clients ----------
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

const pool = new Pool({
  host: process.env.PGHOST || "localhost",
  port: Number(process.env.PGPORT || 5432),
  user: process.env.PGUSER || "postgres",
  password: process.env.PGPASSWORD || "",
  database: process.env.PGDATABASE || "postgres",
});
pool.on("error", (e) => console.error("PG pool error:", e?.message || e));

// ---------- App ----------
const app = express();
app.use(express.json({ limit: "1mb" }));
app.use(morgan("tiny"));
app.use(rateLimit({ windowMs: 60_000, max: 60 }));
app.use(
  cors({
    origin: (origin, cb) => {
      if (!origin) return cb(null, true);
      if (ALLOWED_ORIGINS.length === 0) return cb(null, true); // local/dev
      return cb(ALLOWED_ORIGINS.includes(origin) ? null : new Error("CORS blocked"), true);
    },
  })
);

// ---------- Helpers ----------
const signAccess = (user) =>
  jwt.sign({ sub: user.id, name: user.name }, JWT_SECRET, {
    algorithm: "HS256",
    expiresIn: `${ACCESS_TTL_MIN}m`,
  });

const genRefresh = () => crypto.randomBytes(32).toString("hex");

function authJWT(req, res, next) {
  const h = req.headers.authorization || "";
  const [, token] = h.split(" ");
  if (!token) return res.status(401).json({ error: "Missing bearer token" });
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.userId = Number(payload.sub);
    next();
  } catch {
    res.status(401).json({ error: "Invalid or expired token" });
  }
}

// ---------- Health ----------
app.get("/v1/ping", (_req, res) => res.type("text/plain").send("pong"));

app.get("/v1/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ ok: true, database: "connected" });
  } catch {
    res.status(503).json({ ok: false, database: "disconnected" });
  }
});

// ---------- Auth ----------
app.post("/v1/register", async (req, res) => {
  const { name, email, password, occupation, tz } = req.body || {};
  if (!name || !email || !password)
    return res.status(400).json({ error: "Missing name/email/password" });

  try {
    const password_hash = await bcrypt.hash(password, 12);
    const { rows } = await pool.query(
      `INSERT INTO users (name, email, password_hash, occupation, tz)
       VALUES ($1,$2,$3,$4,$5)
       RETURNING id, name, email, occupation, tz, created_at`,
      [name, String(email).toLowerCase(), password_hash, occupation || null, tz || "UTC"]
    );
    res.status(201).json({ data: rows[0] });
  } catch (err) {
    if (err?.code === "23505") return res.status(409).json({ error: "Email already exists" });
    console.error("Register error:", err?.message || err);
    res.status(500).json({ error: "Server error" });
  }
});

app.post("/v1/login", async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: "Missing email or password" });

  try {
    const { rows } = await pool.query("SELECT * FROM users WHERE email = $1", [
      String(email).toLowerCase(),
    ]);
    const user = rows[0];
    if (!user) return res.status(404).json({ error: "User not found" });

    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(401).json({ error: "Invalid password" });

    const access_token = signAccess(user);
    const refresh_token = genRefresh();
    const refresh_hash = await bcrypt.hash(refresh_token, 12);
    const expiresAt = new Date(Date.now() + REFRESH_TTL_DAYS * 86400_000);

    const { rows: sess } = await pool.query(
      `INSERT INTO auth_sessions (user_id, refresh_token_hash, user_agent, ip, expires_at)
       VALUES ($1,$2,$3,$4,$5)
       RETURNING id, expires_at`,
      [
        user.id,
        refresh_hash,
        req.headers["user-agent"] || null,
        req.headers["x-forwarded-for"] || req.socket?.remoteAddress || req.ip || null,
        expiresAt,
      ]
    );

    res.json({
      user: { id: user.id, name: user.name, email: user.email, tz: user.tz },
      access_token,
      refresh: { session_id: sess[0].id, token: refresh_token, expires_at: sess[0].expires_at },
    });
  } catch (err) {
    console.error("Login error:", err?.message || err);
    res.status(500).json({ error: "Server error" });
  }
});

app.post("/v1/token/refresh", async (req, res) => {
  const { session_id, refresh_token } = req.body || {};
  if (!session_id || !refresh_token)
    return res.status(400).json({ error: "Missing session_id or refresh_token" });

  try {
    const { rows } = await pool.query(
      "SELECT * FROM auth_sessions WHERE id = $1 AND expires_at > now()",
      [session_id]
    );
    const sess = rows[0];
    if (!sess) return res.status(401).json({ error: "Session not found or expired" });

    const ok = await bcrypt.compare(refresh_token, sess.refresh_token_hash);
    if (!ok) return res.status(401).json({ error: "Invalid refresh token" });

    const { rows: urows } = await pool.query("SELECT * FROM users WHERE id = $1", [sess.user_id]);
    const user = urows[0];
    if (!user) return res.status(404).json({ error: "User not found" });

    const access_token = signAccess(user);
    res.json({ access_token });
  } catch (err) {
    console.error("Refresh error:", err?.message || err);
    res.status(500).json({ error: "Server error" });
  }
});

app.post("/v1/logout", async (req, res) => {
  const { session_id } = req.body || {};
  if (!session_id) return res.status(400).json({ error: "Missing session_id" });
  try {
    await pool.query("DELETE FROM auth_sessions WHERE id = $1", [session_id]);
    res.json({ ok: true });
  } catch (err) {
    console.error("Logout error:", err?.message || err);
    res.status(500).json({ error: "Server error" });
  }
});

// ---------- Sessions ----------
app.post("/v1/sessions/start", authJWT, async (req, res) => {
  const { plan, stress_level, content_id } = req.body || {};
  try {
    const { rows } = await pool.query(
      `INSERT INTO sessions (user_id, plan, stress_level, content_id, started_at)
       VALUES ($1,$2,$3,$4,now())
       RETURNING id, user_id, started_at`,
      [req.userId, plan || null, stress_level ?? null, content_id ?? null]
    );
    res.status(201).json({ data: rows[0] });
  } catch (err) {
    console.error("Session start error:", err?.message || err);
    res.status(500).json({ error: "Server error" });
  }
});

app.post("/v1/sessions/:id/finish", authJWT, async (req, res) => {
  const sid = Number(req.params.id);
  try {
    const { rows } = await pool.query(
      `UPDATE sessions SET finished_at = now()
       WHERE id = $1 AND user_id = $2 AND finished_at IS NULL
       RETURNING id, user_id, started_at, finished_at`,
      [sid, req.userId]
    );
    if (!rows[0])
      return res.status(404).json({ error: "Session not found or already finished" });
    res.json({ data: rows[0] });
  } catch (err) {
    console.error("Session finish error:", err?.message || err);
    res.status(500).json({ error: "Server error" });
  }
});

// ---------- Feedback ----------
app.post("/v1/feedback", authJWT, async (req, res) => {
  const { session_id, mood_before, mood_after, note } = req.body || {};
  if (!session_id) return res.status(400).json({ error: "session_id required" });
  try {
    const { rows: owns } = await pool.query(
      "SELECT id FROM sessions WHERE id = $1 AND user_id = $2",
      [session_id, req.userId]
    );
    if (!owns[0]) return res.status(404).json({ error: "Session not found" });

    const { rows } = await pool.query(
      `INSERT INTO feedback (session_id, mood_before, mood_after, note, created_at)
       VALUES ($1,$2,$3,$4,now())
       RETURNING id, session_id, mood_before, mood_after, note, created_at`,
      [session_id, mood_before ?? null, mood_after ?? null, note || null]
    );
    res.status(201).json({ data: rows[0] });
  } catch (err) {
    if (err?.code === "23505")
      return res.status(409).json({ error: "Feedback already exists for this session" });
    console.error("Feedback error:", err?.message || err);
    res.status(500).json({ error: "Server error" });
  }
});

// ---------- Progress ----------
app.post("/v1/progress", authJWT, async (req, res) => {
  const { content_id, status } = req.body || {}; // not_started | in_progress | completed
  if (!content_id || !status)
    return res.status(400).json({ error: "content_id and status required" });

  try {
    const { rows } = await pool.query(
      `INSERT INTO lesson_progress (user_id, content_id, status, last_at)
       VALUES ($1,$2,$3,now())
       ON CONFLICT (user_id, content_id)
       DO UPDATE SET status = EXCLUDED.status, last_at = now()
       RETURNING user_id, content_id, status, last_at`,
      [req.userId, content_id, status]
    );
    res.json({ data: rows[0] });
  } catch (err) {
    console.error("Progress error:", err?.message || err);
    res.status(500).json({ error: "Server error" });
  }
});

// ---------- Content ----------
app.get("/v1/content", async (_req, res) => {
  try {
    const { rows } = await pool.query(
      `SELECT id, slug, title, type, duration_seconds
         FROM content
        WHERE is_active AND NOT is_deleted
        ORDER BY id ASC`
    );
    res.json({ data: rows });
  } catch (err) {
    console.error("Content list error:", err?.message || err);
    res.status(500).json({ error: "Server error" });
  }
});

// ---------- Amoha Guide Chat ----------
const GUIDE_SYSTEM_PROMPT = `
You are "Amoha Guide" — the spiritual companion of Amoha World.
Speak warmly, clearly, and safely. Be concise.
Encourage gentle reflection, the 4–7–8 breath, and Bhakti-aligned mindfulness.
Avoid medical/clinical claims; use supportive language only.
Never call yourself an AI. Never roleplay as the user.
`.trim();

// GET fallback to avoid method confusion
app.get("/v1/guide/chat", (_req, res) => res.type("text/plain").send("OK (use POST)"));

async function guideChatHandler(req, res) {
  try {
    const { query, history = [] } = req.body || {};
    if (!query) return res.status(400).json({ error: "query required" });

    console.log("[GUIDE_CHAT] query:", query);

    const messages = [
      { role: "system", content: GUIDE_SYSTEM_PROMPT },
      ...history,
      { role: "user", content: query },
    ];

    const resp = await openai.chat.completions.create({
      model: process.env.OPENAI_MODEL || "gpt-4o-mini",
      messages,
      temperature: 0.5,
      max_tokens: 300,
    });

    const answer =
      resp?.choices?.[0]?.message?.content?.trim() ||
      "Let’s try a 4–7–8 breath: inhale 4s, hold 7s, exhale 8s. Three rounds.";

    return res.json({ answer });
  } catch (e) {
    const status = e?.status || e?.response?.status;
    const data = e?.response?.data || e?.message || e;
    console.error("🔥 [OpenAI ERROR]", { status, data });
    return res.status(500).json({
      error: "OpenAI error",
      details: { status, data },
      answer:
        "The Amoha Guide is resting. Meanwhile, try the 4–7–8 breath while we reconnect.",
    });
  }
}

app.post("/v1/guide/chat", guideChatHandler);
app.post("/v1/chat", (req, res) => {
  console.warn("DEPRECATION: /v1/chat will be removed; use /v1/guide/chat");
  return guideChatHandler(req, res);
});

// ---------- Debug (ONE copy only; keep before 404) ----------
app.get("/v1/debug/openai", async (_req, res) => {
  try {
    const result = await openai.chat.completions.create({
      model: process.env.OPENAI_MODEL || "gpt-4o-mini",
      messages: [
        { role: "system", content: "You are Amoha Guide, a calm and kind assistant." },
        { role: "user", content: "Say hello in one short sentence." },
      ],
      max_tokens: 40,
      temperature: 0.3,
    });

    res.json({
      ok: true,
      model: process.env.OPENAI_MODEL || "gpt-4o-mini",
      text: result?.choices?.[0]?.message?.content ?? null,
    });
  } catch (e) {
    const status = e?.status || e?.response?.status;
    const data = e?.response?.data || e?.message || e;
    console.error("🔥 [OpenAI PING ERROR]", { status, data });
    res.status(500).json({ ok: false, status, error: data });
  }
});

app.get("/v1/debug/openai/ping", async (_req, res) => {
  try {
    const result = await openai.chat.completions.create({
      model: process.env.OPENAI_MODEL || "gpt-4o-mini",
      messages: [
        { role: "system", content: "You are Amoha Guide, a calm and kind assistant." },
        { role: "user", content: "Say hello in one sentence." },
      ],
      max_tokens: 50,
    });
    res.json({ ok: true, response: result.choices[0].message });
  } catch (e) {
    const status = e?.status || e?.response?.status;
    const data = e?.response?.data || e?.message || e;
    console.error("🔥 [OpenAI PING ERROR]", { status, data });
    res.status(500).json({ ok: false, status, error: data });
  }
});

app.get("/__routes", (_req, res) => {
  const out = [];
  app._router.stack.forEach((m) => {
    if (m.route && m.route.path) {
      const methods = Object.keys(m.route.methods)
        .map((k) => k.toUpperCase())
        .join(",");
      out.push({ methods, path: m.route.path });
    }
  });
  res.json(out);
});

// ---------- 404 ----------
app.use((req, res) =>
  res.status(404).json({ error: `Route not found: ${req.method} ${req.originalUrl}` })
);

// ---------- Start ----------
console.log("Booting from:", __filename);
app.listen(PORT, () => console.log(`✅ Amoha API running on http://localhost:${PORT}`));
