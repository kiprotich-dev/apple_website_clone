require("dotenv").config();

const path = require("node:path");
const express = require("express");
const session = require("express-session");
const connectPgSimple = require("connect-pg-simple");
const { rateLimit } = require("express-rate-limit");
const helmet = require("helmet");
const nodemailer = require("nodemailer");
const { Pool } = require("pg");
const {
  createToken,
  hashPassword,
  hashToken,
  normalizeEmail,
  normalizeText,
  validatePassword,
  verifyPassword,
} = require("./src/security");

const PRODUCTS = new Set([
  "iPhone 16 Pro",
  "MacBook Air",
  "iPad Air",
  "Apple Watch Series 10",
  "AirPods 4",
  "Apple Card",
]);
const CONDITIONS = new Set(["excellent", "good", "fair"]);
const SESSION_COOKIE = "appleclone.sid";
const SESSION_MAX_AGE = 7 * 24 * 60 * 60 * 1000;

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function readConfig(env = process.env) {
  const appOrigin = env.APP_ORIGIN || "http://127.0.0.1:3000";
  let origin;
  try {
    const parsedOrigin = new URL(appOrigin);
    if (!["http:", "https:"].includes(parsedOrigin.protocol) || parsedOrigin.origin !== appOrigin) {
      throw new Error("APP_ORIGIN must be an origin without a path or trailing slash");
    }
    origin = parsedOrigin.origin;
  } catch {
    throw new Error("APP_ORIGIN must be a valid origin without a path or trailing slash");
  }

  const isProduction = env.NODE_ENV === "production";
  if (isProduction && !origin.startsWith("https://")) {
    throw new Error("APP_ORIGIN must use HTTPS in production");
  }
  if (isProduction && env.PGSSL !== "true") {
    throw new Error("PGSSL=true is required in production");
  }
  if (!env.PGUSER || !env.PGDATABASE || !env.PGPASSWORD) {
    throw new Error("PGUSER, PGDATABASE, and PGPASSWORD must be configured");
  }
  if (env.SMTP_PORT && (!Number.isInteger(Number(env.SMTP_PORT)) || Number(env.SMTP_PORT) < 1 || Number(env.SMTP_PORT) > 65535)) {
    throw new Error("SMTP_PORT must be a valid TCP port");
  }

  const sessionSecret = env.SESSION_SECRET || "";
  if (Buffer.byteLength(sessionSecret, "utf8") < 32) {
    throw new Error("SESSION_SECRET must contain at least 32 bytes");
  }

  const smtpValues = [
    env.SMTP_HOST,
    env.SMTP_PORT,
    env.SMTP_USER,
    env.SMTP_PASS,
    env.SMTP_FROM,
  ];
  const emailConfigured = smtpValues.every((value) => typeof value === "string" && value.trim());
  if (isProduction && !emailConfigured) {
    throw new Error("SMTP settings are required in production");
  }

  return {
    emailConfigured,
    isProduction,
    origin,
    port: Number(env.PORT || 3000),
    sessionSecret,
    smtp: emailConfigured
      ? {
          host: env.SMTP_HOST,
          port: Number(env.SMTP_PORT),
          secure: env.SMTP_SECURE === "true",
          requireTLS: env.SMTP_SECURE !== "true",
          auth: { user: env.SMTP_USER, pass: env.SMTP_PASS },
          tls: { minVersion: "TLSv1.2" },
          disableFileAccess: true,
          disableUrlAccess: true,
        }
      : null,
    smtpFrom: emailConfigured ? env.SMTP_FROM : null,
    trustProxy: env.TRUST_PROXY === "1",
  };
}

function cookieOptions(isProduction) {
  return {
    httpOnly: true,
    sameSite: "lax",
    secure: isProduction,
    path: "/",
  };
}

function requireBody(body, fields) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new HttpError(400, "Please check the form and try again.");
  }
  for (const [field, valid] of Object.entries(fields)) {
    if (!valid(body[field])) {
      throw new HttpError(400, "Please check the form and try again.");
    }
  }
}

function createTransporter(config) {
  return config.smtp ? nodemailer.createTransport(config.smtp) : null;
}

function createApp({ pool, config, transporter = createTransporter(config) }) {
  const app = express();
  const PgSession = connectPgSimple(session);
  const cookie = cookieOptions(config.isProduction);

  app.disable("x-powered-by");
  if (config.trustProxy) app.set("trust proxy", 1);
  const cspDirectives = {
    defaultSrc: ["'self'"],
    baseUri: ["'self'"],
    connectSrc: ["'self'"],
    fontSrc: ["'self'", "https://fonts.gstatic.com"],
    formAction: ["'self'"],
    frameAncestors: ["'none'"],
    imgSrc: ["'self'", "https://images.unsplash.com", "data:"],
    objectSrc: ["'none'"],
    scriptSrc: ["'self'"],
    styleSrc: ["'self'", "https://fonts.googleapis.com"],
  };
  if (config.isProduction) cspDirectives.upgradeInsecureRequests = [];
  app.use(
    helmet({
      contentSecurityPolicy: { directives: cspDirectives },
      crossOriginEmbedderPolicy: false,
      referrerPolicy: { policy: "no-referrer" },
    }),
  );
  app.use(express.json({ limit: "16kb", strict: true }));
  app.use((req, res, next) => {
    if (req.path.startsWith("/api/")) {
      res.set("Cache-Control", "no-store");
    }
    if (["POST", "PUT", "PATCH", "DELETE"].includes(req.method) && req.path.startsWith("/api/")) {
      if (req.get("origin") !== config.origin) {
        return res.status(403).json({ message: "Request origin was not accepted." });
      }
      if (!req.is("application/json")) {
        return res.status(415).json({ message: "Use a JSON form submission." });
      }
    }
    return next();
  });
  app.use(
    session({
      name: SESSION_COOKIE,
      secret: config.sessionSecret,
      resave: false,
      saveUninitialized: false,
      store: new PgSession({
        pool,
        tableName: "user_sessions",
        createTableIfMissing: true,
        ttl: SESSION_MAX_AGE / 1000,
        pruneSessionInterval: 15 * 60,
      }),
      cookie: { ...cookie, maxAge: SESSION_MAX_AGE },
    }),
  );
  app.use(
    "/api",
    rateLimit({
      windowMs: 60 * 1000,
      limit: 180,
      standardHeaders: true,
      legacyHeaders: false,
    }),
  );

  const authLimit = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 8,
    standardHeaders: true,
    legacyHeaders: false,
  });
  const formLimit = rateLimit({
    windowMs: 10 * 60 * 1000,
    limit: 8,
    standardHeaders: true,
    legacyHeaders: false,
  });

  function requireEmail() {
    if (!transporter) {
      throw new HttpError(503, "Email delivery is not configured yet. Please try again later.");
    }
  }

  async function sendEmail({ to, subject, text, html }) {
    requireEmail();
    await transporter.sendMail({ from: config.smtpFrom, to, subject, text, html });
  }

  function emailActionUrl(action, token) {
    const url = new URL("/forms.html", config.origin);
    url.searchParams.set(
      "type",
      action === "newsletter" || action === "unsubscribe" ? "newsletter" : "account",
    );
    url.hash = `${action}=${encodeURIComponent(token)}`;
    return url.toString();
  }

  async function sendVerificationEmail(email, token) {
    const link = emailActionUrl("verify", token);
    await sendEmail({
      to: email,
      subject: "Verify your email",
      text: `Confirm your email address: ${link}\n\nThis link expires in 24 hours.`,
      html: `<p>Confirm your email address by opening this link:</p><p><a href="${link}">Verify email</a></p><p>This link expires in 24 hours.</p>`,
    });
  }

  async function sendPasswordResetEmail(email, token) {
    const link = emailActionUrl("reset", token);
    await sendEmail({
      to: email,
      subject: "Reset your password",
      text: `Reset your password: ${link}\n\nThis link expires in one hour. If you did not request this, you can ignore this message.`,
      html: `<p>Reset your password by opening this link:</p><p><a href="${link}">Reset password</a></p><p>This link expires in one hour. If you did not request this, you can ignore this message.</p>`,
    });
  }

  async function sendNewsletterConfirmation(email, token, unsubscribeToken) {
    const link = emailActionUrl("newsletter", token);
    const unsubscribeLink = emailActionUrl("unsubscribe", unsubscribeToken);
    await sendEmail({
      to: email,
      subject: "Confirm your newsletter signup",
      text: `Confirm your signup: ${link}\n\nThis link expires in 24 hours. To cancel this signup, use: ${unsubscribeLink}`,
      html: `<p>Confirm your newsletter signup by opening this link:</p><p><a href="${link}">Confirm signup</a></p><p>This link expires in 24 hours. <a href="${unsubscribeLink}">Cancel this signup</a>.</p>`,
    });
  }

  app.get("/", (_req, res) => res.sendFile(path.join(__dirname, "index.html")));
  app.get("/forms.html", (_req, res) => res.sendFile(path.join(__dirname, "forms.html")));
  app.get("/forms-content.html", (_req, res) => res.sendFile(path.join(__dirname, "forms-content.html")));
  app.get("/styles.css", (_req, res) => res.sendFile(path.join(__dirname, "styles.css")));
  app.get("/script.js", (_req, res) => res.sendFile(path.join(__dirname, "script.js")));
  app.get("/forms.js", (_req, res) => res.sendFile(path.join(__dirname, "forms.js")));

  app.post("/api/forms/contact", formLimit, async (req, res) => {
    const name = normalizeText(req.body?.name, 100);
    const email = normalizeEmail(req.body?.email);
    const message = normalizeText(req.body?.message, 3000);
    if (!name || !email || !message) {
      throw new HttpError(400, "Please check the form and try again.");
    }
    await pool.query(
      "INSERT INTO contact_messages (name, email, message) VALUES ($1, $2, $3)",
      [name, email, message],
    );
    return res.status(201).json({ message: "Thanks. Your message has been received." });
  });

  app.post("/api/forms/trade-in", formLimit, async (req, res) => {
    const name = normalizeText(req.body?.name, 100);
    const email = normalizeEmail(req.body?.email);
    const device = normalizeText(req.body?.device, 120);
    const condition = req.body?.condition;
    const details = normalizeText(req.body?.details, 1000, { required: false });
    if (!name || !email || !device || !CONDITIONS.has(condition) || details === null) {
      throw new HttpError(400, "Please check the form and try again.");
    }
    await pool.query(
      "INSERT INTO trade_in_requests (name, email, device, condition, details) VALUES ($1, $2, $3, $4, $5)",
      [name, email, device, condition, details || null],
    );
    return res.status(201).json({ message: "Thanks. Your trade-in request has been received." });
  });

  app.post("/api/forms/product-inquiry", formLimit, async (req, res) => {
    const name = normalizeText(req.body?.name, 100);
    const email = normalizeEmail(req.body?.email);
    const product = req.body?.product;
    const message = normalizeText(req.body?.message, 2000, { required: false });
    if (!name || !email || !PRODUCTS.has(product) || message === null) {
      throw new HttpError(400, "Please check the form and try again.");
    }
    await pool.query(
      "INSERT INTO product_inquiries (name, email, product, message) VALUES ($1, $2, $3, $4)",
      [name, email, product, message || null],
    );
    return res.status(201).json({ message: "Thanks. Your product inquiry has been received." });
  });

  app.post("/api/forms/newsletter", formLimit, async (req, res) => {
    requireBody(req.body, {
      consent: (value) => value === true,
      email: (value) => normalizeEmail(value) !== null,
    });
    requireEmail();
    const email = normalizeEmail(req.body.email);
    const token = createToken();
    const unsubscribeToken = createToken();
    const tokenHash = hashToken(token);
    const unsubscribeTokenHash = hashToken(unsubscribeToken);
    const result = await pool.query(
      `INSERT INTO newsletter_subscribers
         (email, confirmation_token_hash, confirmation_expires_at, unsubscribe_token_hash, unsubscribed_at)
       VALUES ($1, $2, now() + interval '24 hours', $3, NULL)
       ON CONFLICT (email) DO UPDATE
       SET confirmation_token_hash = EXCLUDED.confirmation_token_hash,
           confirmation_expires_at = EXCLUDED.confirmation_expires_at,
           unsubscribe_token_hash = EXCLUDED.unsubscribe_token_hash,
           unsubscribed_at = NULL
       WHERE newsletter_subscribers.confirmed_at IS NULL
       RETURNING email`,
      [email, tokenHash, unsubscribeTokenHash],
    );
    if (result.rowCount > 0) await sendNewsletterConfirmation(email, token, unsubscribeToken);
    return res.status(202).json({ message: "If signup is available, a confirmation link will arrive by email." });
  });

  app.post("/api/auth/register", authLimit, async (req, res) => {
    requireEmail();
    const displayName = normalizeText(req.body?.name, 80);
    const email = normalizeEmail(req.body?.email);
    const password = req.body?.password;
    if (!displayName || !email || !validatePassword(password)) {
      throw new HttpError(400, "Enter your name, a valid email address, and a password of 12–128 characters.");
    }

    let user = await pool.query(
      "SELECT id, email_verified_at FROM users WHERE email = $1",
      [email],
    );
    if (user.rowCount && user.rows[0].email_verified_at) {
      return res.status(202).json({ message: "If signup is available, a verification link will arrive by email." });
    }

    if (!user.rowCount) {
      const passwordHash = await hashPassword(password);
      await pool.query(
        "INSERT INTO users (email, display_name, password_hash) VALUES ($1, $2, $3) ON CONFLICT (email) DO NOTHING",
        [email, displayName, passwordHash],
      );
      user = await pool.query(
        "SELECT id, email_verified_at FROM users WHERE email = $1",
        [email],
      );
    }
    if (!user.rowCount || user.rows[0].email_verified_at) {
      return res.status(202).json({ message: "If signup is available, a verification link will arrive by email." });
    }

    const token = createToken();
    await pool.query(
      `INSERT INTO email_verification_tokens (user_id, token_hash, expires_at)
       VALUES ($1, $2, now() + interval '24 hours')
       ON CONFLICT (user_id) DO UPDATE SET token_hash = EXCLUDED.token_hash, expires_at = EXCLUDED.expires_at`,
      [user.rows[0].id, hashToken(token)],
    );
    await sendVerificationEmail(email, token);
    return res.status(202).json({ message: "Check your email for a verification link to finish creating your account." });
  });

  app.post("/api/auth/login", authLimit, async (req, res) => {
    const email = normalizeEmail(req.body?.email);
    const password = req.body?.password;
    if (!email || typeof password !== "string" || password.length > 128) {
      throw new HttpError(400, "Enter a valid email address and password.");
    }
    const user = await pool.query(
      "SELECT id, email, display_name, password_hash, email_verified_at FROM users WHERE email = $1",
      [email],
    );
    const storedHash = user.rowCount ? user.rows[0].password_hash : await dummyPasswordHash;
    const passwordMatches = await verifyPassword(password, storedHash);
    if (!user.rowCount || !user.rows[0].email_verified_at || !passwordMatches) {
      throw new HttpError(401, "Unable to sign in. Check your credentials and verify your email.");
    }

    await new Promise((resolve, reject) => {
      req.session.regenerate((error) => (error ? reject(error) : resolve()));
    });
    req.session.userId = String(user.rows[0].id);
    return res.json({
      user: {
        email: user.rows[0].email,
        name: user.rows[0].display_name,
      },
    });
  });

  app.get("/api/auth/me", async (req, res) => {
    if (!req.session.userId) return res.json({ user: null });
    const user = await pool.query(
      "SELECT email, display_name, email_verified_at FROM users WHERE id = $1",
      [req.session.userId],
    );
    if (!user.rowCount || !user.rows[0].email_verified_at) {
      await new Promise((resolve, reject) => {
        req.session.destroy((error) => (error ? reject(error) : resolve()));
      });
      res.clearCookie(SESSION_COOKIE, cookie);
      return res.json({ user: null });
    }
    return res.json({
      user: { email: user.rows[0].email, name: user.rows[0].display_name },
    });
  });

  app.post("/api/auth/logout", async (req, res) => {
    await new Promise((resolve, reject) => {
      req.session.destroy((error) => (error ? reject(error) : resolve()));
    });
    res.clearCookie(SESSION_COOKIE, cookie);
    return res.json({ message: "You have been signed out." });
  });

  app.post("/api/auth/verify-email", authLimit, async (req, res) => {
    const tokenHash = hashToken(req.body?.token);
    if (!tokenHash) throw new HttpError(400, "This verification link is invalid or expired.");
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const token = await client.query(
        "DELETE FROM email_verification_tokens WHERE token_hash = $1 AND expires_at > now() RETURNING user_id",
        [tokenHash],
      );
      if (!token.rowCount) throw new HttpError(400, "This verification link is invalid or expired.");
      await client.query(
        "UPDATE users SET email_verified_at = now() WHERE id = $1",
        [token.rows[0].user_id],
      );
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
    return res.json({ message: "Your email is verified. You can now sign in." });
  });

  app.post("/api/auth/password-reset/request", authLimit, async (req, res) => {
    requireBody(req.body, { email: (value) => normalizeEmail(value) !== null });
    requireEmail();
    const email = normalizeEmail(req.body.email);
    const user = await pool.query(
      "SELECT id FROM users WHERE email = $1 AND email_verified_at IS NOT NULL",
      [email],
    );
    if (user.rowCount) {
      const token = createToken();
      await pool.query(
        `INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
         VALUES ($1, $2, now() + interval '1 hour')
         ON CONFLICT (user_id) DO UPDATE SET token_hash = EXCLUDED.token_hash, expires_at = EXCLUDED.expires_at`,
        [user.rows[0].id, hashToken(token)],
      );
      await sendPasswordResetEmail(email, token);
    }
    return res.status(202).json({ message: "If the account is eligible, a password reset link will arrive by email." });
  });

  app.post("/api/auth/password-reset/confirm", authLimit, async (req, res) => {
    const tokenHash = hashToken(req.body?.token);
    const password = req.body?.password;
    if (!tokenHash || !validatePassword(password)) {
      throw new HttpError(400, "This reset link is invalid or expired, or the password does not meet the requirements.");
    }
    const passwordHash = await hashPassword(password);
    const client = await pool.connect();
    let userId;
    try {
      await client.query("BEGIN");
      const token = await client.query(
        "DELETE FROM password_reset_tokens WHERE token_hash = $1 AND expires_at > now() RETURNING user_id",
        [tokenHash],
      );
      if (!token.rowCount) throw new HttpError(400, "This reset link is invalid or expired.");
      userId = String(token.rows[0].user_id);
      await client.query(
        "UPDATE users SET password_hash = $1 WHERE id = $2",
        [passwordHash, userId],
      );
      await client.query("DELETE FROM password_reset_tokens WHERE user_id = $1", [userId]);
      await client.query("DELETE FROM user_sessions WHERE sess->>'userId' = $1", [userId]);
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
    return res.json({ message: "Your password was reset. Sign in with your new password." });
  });

  app.post("/api/auth/newsletter/confirm", authLimit, async (req, res) => {
    const tokenHash = hashToken(req.body?.token);
    if (!tokenHash) throw new HttpError(400, "This confirmation link is invalid or expired.");
    const result = await pool.query(
      `UPDATE newsletter_subscribers
       SET confirmed_at = now(), confirmation_token_hash = NULL, confirmation_expires_at = NULL
       WHERE confirmation_token_hash = $1 AND confirmation_expires_at > now()
       RETURNING email`,
      [tokenHash],
    );
    if (!result.rowCount) throw new HttpError(400, "This confirmation link is invalid or expired.");
    return res.json({ message: "Your newsletter signup is confirmed." });
  });

  app.post("/api/auth/newsletter/unsubscribe", authLimit, async (req, res) => {
    const tokenHash = hashToken(req.body?.token);
    if (!tokenHash) throw new HttpError(400, "This unsubscribe link is invalid or expired.");
    const result = await pool.query(
      `UPDATE newsletter_subscribers
       SET confirmed_at = NULL,
           confirmation_token_hash = NULL,
           confirmation_expires_at = NULL,
           unsubscribe_token_hash = NULL,
           unsubscribed_at = now()
       WHERE unsubscribe_token_hash = $1
       RETURNING email`,
      [tokenHash],
    );
    if (!result.rowCount) throw new HttpError(400, "This unsubscribe link is invalid or expired.");
    return res.json({ message: "You have been unsubscribed from email updates." });
  });

  app.use((_req, res) => res.status(404).json({ message: "Not found." }));
  app.use((error, req, res, _next) => {
    const status = error instanceof HttpError
      ? error.status
      : error.status === 413
        ? 413
        : error.type === "entity.parse.failed"
          ? 400
          : 500;
    if (status >= 500) {
      console.error("Request failed", {
        method: req.method,
        path: req.path,
        code: error.code || "internal_error",
      });
    }
    if (res.headersSent) return;
    return res.status(status).json({
      message: error instanceof HttpError
        ? error.message
        : status === 413
          ? "The submitted form is too large."
          : status === 400
            ? "The submitted form is not valid JSON."
            : "The request could not be completed. Please try again.",
    });
  });

  return app;
}

async function ensureSchema(pool) {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      email VARCHAR(254) NOT NULL UNIQUE,
      display_name VARCHAR(80) NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      email_verified_at TIMESTAMPTZ
    );
    CREATE TABLE IF NOT EXISTS email_verification_tokens (
      user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      token_hash CHAR(64) NOT NULL UNIQUE,
      expires_at TIMESTAMPTZ NOT NULL
    );
    CREATE TABLE IF NOT EXISTS password_reset_tokens (
      user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      token_hash CHAR(64) NOT NULL UNIQUE,
      expires_at TIMESTAMPTZ NOT NULL
    );
    CREATE TABLE IF NOT EXISTS contact_messages (
      id BIGSERIAL PRIMARY KEY,
      name VARCHAR(100) NOT NULL,
      email VARCHAR(254) NOT NULL,
      message VARCHAR(3000) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS trade_in_requests (
      id BIGSERIAL PRIMARY KEY,
      name VARCHAR(100) NOT NULL,
      email VARCHAR(254) NOT NULL,
      device VARCHAR(120) NOT NULL,
      condition VARCHAR(10) NOT NULL CHECK (condition IN ('excellent', 'good', 'fair')),
      details VARCHAR(1000),
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS product_inquiries (
      id BIGSERIAL PRIMARY KEY,
      name VARCHAR(100) NOT NULL,
      email VARCHAR(254) NOT NULL,
      product VARCHAR(80) NOT NULL,
      message VARCHAR(2000),
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS newsletter_subscribers (
      email VARCHAR(254) PRIMARY KEY,
      confirmation_token_hash CHAR(64) UNIQUE,
      confirmation_expires_at TIMESTAMPTZ,
      unsubscribe_token_hash CHAR(64),
      confirmed_at TIMESTAMPTZ,
      unsubscribed_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    ALTER TABLE newsletter_subscribers ADD COLUMN IF NOT EXISTS unsubscribe_token_hash CHAR(64);
    ALTER TABLE newsletter_subscribers ADD COLUMN IF NOT EXISTS unsubscribed_at TIMESTAMPTZ;
    CREATE INDEX IF NOT EXISTS contact_messages_created_at_idx ON contact_messages (created_at);
    CREATE INDEX IF NOT EXISTS trade_in_requests_created_at_idx ON trade_in_requests (created_at);
    CREATE INDEX IF NOT EXISTS product_inquiries_created_at_idx ON product_inquiries (created_at);
    CREATE UNIQUE INDEX IF NOT EXISTS newsletter_unsubscribe_token_idx ON newsletter_subscribers (unsubscribe_token_hash) WHERE unsubscribe_token_hash IS NOT NULL;
  `);
}

const dummyPasswordHash = hashPassword("not-a-real-user-password");

async function start() {
  const config = readConfig();
  const pool = new Pool({
    host: process.env.PGHOST || "127.0.0.1",
    port: Number(process.env.PGPORT || 5432),
    database: process.env.PGDATABASE || "apple_website",
    user: process.env.PGUSER || "",
    password: process.env.PGPASSWORD || "",
    ssl: process.env.PGSSL === "true" ? { rejectUnauthorized: true } : false,
    max: 10,
    connectionTimeoutMillis: 5000,
    idleTimeoutMillis: 30000,
  });
  pool.on("error", (error) => {
    console.error("Database pool error", { code: error.code || "database_error" });
  });
  try {
    await ensureSchema(pool);
  } catch (error) {
    await pool.end();
    throw error;
  }
  const app = createApp({ pool, config });
  const server = app.listen(config.port, "127.0.0.1", () => {
    console.log(`Apple-inspired site listening on ${config.origin}`);
    if (!config.emailConfigured) {
      console.warn("SMTP is not configured; account verification, password reset, and newsletter confirmation are unavailable.");
    }
  });
  server.on("error", (error) => {
    console.error("Server failed to start", { code: error.code || "listen_error" });
    process.exitCode = 1;
    pool.end().catch(() => {});
  });
}

if (require.main === module) {
  start().catch((error) => {
    console.error("Startup failed", { code: error.code || "startup_error" });
    process.exitCode = 1;
  });
}

module.exports = {
  createApp,
  ensureSchema,
  readConfig,
};
