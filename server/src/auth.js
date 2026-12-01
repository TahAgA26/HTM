
const crypto = require("node:crypto");
const storage = require("./storage");
const emailService = require("./email");

const OTP_TTL = 5 * 60 * 1000;
const MAX_ATTEMPTS = 5;
const RESEND_DELAY = 60 * 1000;
const TOKEN_TTL = 7 * 24 * 60 * 60;

const pendingOtps = new Map();

function normalizeEmail(email) {
  return String(email || "").trim().toLowerCase();
}

function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function hash(value) {
  return crypto.createHash("sha256")
    .update(value)
    .digest("hex");
}

function createOtp() {
  return crypto.randomInt(0, 1000000)
    .toString()
    .padStart(6, "0");
}

function createToken(userId) {
  const secret = process.env.HTM_TOKEN_SECRET || "";

  if (secret.length < 32) {
    throw new Error("TOKEN_SECRET_NOT_CONFIGURED");
  }

  const payload = Buffer.from(JSON.stringify({
    sub: userId,
    exp: Math.floor(Date.now() / 1000) + TOKEN_TTL
  })).toString("base64url");

  const signature = crypto
    .createHmac("sha256", secret)
    .update(payload)
    .digest("hex");

  return `${payload}.${signature}`;
}

async function requestOtp(email) {
  email = normalizeEmail(email);

  if (!validEmail(email)) {
    throw new Error("INVALID_EMAIL");
  }

  const now = Date.now();
  const previous = pendingOtps.get(email);

  if (previous && now - previous.createdAt < RESEND_DELAY) {
    throw new Error("OTP_COOLDOWN");
  }

  const code = createOtp();

  // ابتدا ایمیل ارسال می‌شود.
  await emailService.sendOtpEmail(email, code);

  // کد فقط پس از ارسال موفق ثبت می‌شود.
  pendingOtps.set(email, {
    codeHash: hash(code),
    createdAt: now,
    expiresAt: now + OTP_TTL,
    attempts: 0
  });

  return {
    email,
    expiresIn: OTP_TTL / 1000,
    message: "OTP_SENT"
  };
}

async function verifyOtp(email, code) {
  email = normalizeEmail(email);
  code = String(code || "").trim();

  const record = pendingOtps.get(email);

  if (!record) {
    throw new Error("OTP_NOT_FOUND");
  }

  if (Date.now() > record.expiresAt) {
    pendingOtps.delete(email);
    throw new Error("OTP_EXPIRED");
  }

  if (record.attempts >= MAX_ATTEMPTS) {
    pendingOtps.delete(email);
    throw new Error("TOO_MANY_ATTEMPTS");
  }

  record.attempts++;

  const validFormat = /^\d{6}$/.test(code);

  const received = Buffer.from(hash(code));
  const expected = Buffer.from(record.codeHash);

  const matches =
    validFormat &&
    crypto.timingSafeEqual(received, expected);

  if (!matches) {
    if (record.attempts >= MAX_ATTEMPTS) {
      pendingOtps.delete(email);
      throw new Error("TOO_MANY_ATTEMPTS");
    }

    throw new Error("INVALID_OTP");
  }

  pendingOtps.delete(email);
  return true;
}

async function findUserByEmail(email) {
  const users = await storage.readData("users");

  return users.find(
    user => user.email === normalizeEmail(email)
  ) || null;
}

async function registerUser(email, username, displayName) {
  email = normalizeEmail(email);
  username = String(username || "").trim().toLowerCase();
  displayName = String(displayName || "").trim();

  if (!validEmail(email)) {
    throw new Error("INVALID_EMAIL");
  }

  if (!/^[a-z0-9_]{3,20}$/.test(username)) {
    throw new Error("INVALID_USERNAME");
  }

  if (displayName.length < 2 || displayName.length > 40) {
    throw new Error("INVALID_DISPLAY_NAME");
  }

  const users = await storage.readData("users");

  if (users.some(user => user.email === email)) {
    throw new Error("EMAIL_ALREADY_REGISTERED");
  }

  if (users.some(user => user.username === username)) {
    throw new Error("USERNAME_TAKEN");
  }

  const user = {
    id: crypto.randomUUID(),
    email,
    username,
    displayName,
    role: "USER",
    permissions: [],
    blueBadge: false,
    status: "ACTIVE",
    createdAt: new Date().toISOString()
  };

  await storage.addItem("users", user);

  return user;
}

async function completeLogin(email, code, profile = {}) {
  email = normalizeEmail(email);

  await verifyOtp(email, code);

  let user = await findUserByEmail(email);

  if (!user) {
    user = await registerUser(
      email,
      profile.username,
      profile.displayName
    );
  }

  if (user.status !== "ACTIVE") {
    throw new Error("ACCOUNT_NOT_ACTIVE");
  }

  const token = createToken(user.id);

  return {
    token,
    expiresIn: TOKEN_TTL,
    user: {
      id: user.id,
      username: user.username,
      displayName: user.displayName,
      role: user.role,
      blueBadge: user.blueBadge
    }
  };
}

module.exports = {
  requestOtp,
  verifyOtp,
  findUserByEmail,
  registerUser,
  completeLogin,
  normalizeEmail
};
