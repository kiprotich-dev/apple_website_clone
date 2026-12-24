const test = require("node:test");
const assert = require("node:assert/strict");
const {
  createToken,
  hashPassword,
  hashToken,
  normalizeEmail,
  normalizeText,
  validatePassword,
  verifyPassword,
} = require("./security");
const { readConfig } = require("../server");

const baseEnvironment = {
  APP_ORIGIN: "http://127.0.0.1:3000",
  NODE_ENV: "development",
  PGDATABASE: "apple_website_test",
  PGPASSWORD: "test-only-password",
  PGUSER: "apple_website_test",
  SESSION_SECRET: "a-local-test-secret-with-at-least-thirty-two-bytes",
};

test("normalizes valid emails and rejects malformed or oversized addresses", () => {
  assert.equal(normalizeEmail("  SHOPPER@Example.COM "), "shopper@example.com");
  assert.equal(normalizeEmail("not-an-email"), null);
  assert.equal(normalizeEmail("user@example.com\r\nBcc:attacker@example.com"), null);
  assert.equal(normalizeEmail("user@example.com;attacker@example.net"), null);
  assert.equal(normalizeEmail(`${"a".repeat(250)}@example.com`), null);
  assert.equal(normalizeEmail(null), null);
});

test("text validation trims input, enforces limits, and supports optional values", () => {
  assert.equal(normalizeText("  Hello  ", 10), "Hello");
  assert.equal(normalizeText("", 10), null);
  assert.equal(normalizeText("123456", 5), null);
  assert.equal(normalizeText("hello\u0000world", 20), null);
  assert.equal(normalizeText("", 10, { required: false }), "");
});

test("password policy accepts only 12 through 128 character strings", () => {
  assert.equal(validatePassword("long-enough-password"), true);
  assert.equal(validatePassword("short"), false);
  assert.equal(validatePassword("x".repeat(129)), false);
  assert.equal(validatePassword(null), false);
});

test("password hashes are salted and verification uses the exact password", async () => {
  const firstHash = await hashPassword("correct horse battery staple");
  const secondHash = await hashPassword("correct horse battery staple");
  assert.notEqual(firstHash, secondHash);
  assert.equal(await verifyPassword("correct horse battery staple", firstHash), true);
  assert.equal(await verifyPassword("incorrect password", firstHash), false);
  assert.equal(await verifyPassword("password", "invalid-hash"), false);
});

test("confirmation tokens are random and stored as one-way digests", () => {
  const token = createToken();
  assert.match(token, /^[A-Za-z0-9_-]{43}$/);
  assert.match(hashToken(token), /^[0-9a-f]{64}$/);
  assert.equal(hashToken(token), hashToken(token));
  assert.notEqual(hashToken(createToken()), hashToken(token));
  assert.equal(hashToken("invalid"), null);
});

test("local config requires database credentials and a strong session secret", () => {
  assert.equal(readConfig(baseEnvironment).emailConfigured, false);
  assert.throws(
    () => readConfig({ ...baseEnvironment, SESSION_SECRET: "short" }),
    /SESSION_SECRET/,
  );
  assert.throws(
    () => readConfig({ ...baseEnvironment, PGPASSWORD: "" }),
    /PGUSER, PGDATABASE, and PGPASSWORD/,
  );
  assert.throws(
    () => readConfig({ ...baseEnvironment, APP_ORIGIN: "http://localhost:3000/path" }),
    /APP_ORIGIN/,
  );
});

test("production config requires HTTPS, PostgreSQL TLS, and SMTP settings", () => {
  const production = {
    ...baseEnvironment,
    APP_ORIGIN: "https://shop.example.com",
    NODE_ENV: "production",
    PGSSL: "true",
    SMTP_FROM: "store@example.com",
    SMTP_HOST: "smtp.example.com",
    SMTP_PASS: "test-only",
    SMTP_PORT: "587",
    SMTP_USER: "store@example.com",
  };
  assert.equal(readConfig(production).emailConfigured, true);
  assert.throws(
    () => readConfig({ ...production, APP_ORIGIN: "http://shop.example.com" }),
    /HTTPS/,
  );
  assert.throws(
    () => readConfig({ ...production, PGSSL: "false" }),
    /PGSSL/,
  );
  assert.throws(
    () => readConfig({ ...production, SMTP_HOST: "" }),
    /SMTP settings/,
  );
});
