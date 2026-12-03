
const crypto = require("node:crypto");
const { promisify } = require("node:util");
const storage = require("./storage");

const scryptAsync = promisify(crypto.scrypt);

const TOKEN_TTL = 7 * 24 * 60 * 60;

const USERNAME_PATTERN = /^[a-z][a-z0-9_]{2,29}$/;

const PASSWORD_MIN_LENGTH = 10;
const PASSWORD_MAX_LENGTH = 128;

const SCRYPT_OPTIONS = {
  N: 16384,
  r: 8,
  p: 1,
  maxmem: 64 * 1024 * 1024
};

function normalizeUsername(username) {
  return String(username || "").trim().toLowerCase();
}

function validUsername(username) {
  return USERNAME_PATTERN.test(username);
}

function validPassword(password) {
  return (
    typeof password === "string" &&
    password.length >= PASSWORD_MIN_LENGTH &&
    password.length <= PASSWORD_MAX_LENGTH &&
    Buffer.byteLength(password, "utf8") <= 512
  );
}

function getReservedOwnerUsername() {
  return normalizeUsername(process.env.HTM_OWNER_USERNAME);
}

function isReservedUsername(username) {
  const reserved = getReservedOwnerUsername();

  return Boolean(reserved && username === reserved);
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

async function hashPassword(password) {
  if (!validPassword(password)) {
    throw new Error("INVALID_PASSWORD");
  }

  const salt = crypto.randomBytes(16);

  const derivedKey = await scryptAsync(
    password,
    salt,
    64,
    SCRYPT_OPTIONS
  );

  return [
    "scrypt",
    SCRYPT_OPTIONS.N,
    SCRYPT_OPTIONS.r,
    SCRYPT_OPTIONS.p,
    salt.toString("hex"),
    derivedKey.toString("hex")
  ].join("$");
}

async function verifyPassword(password, storedHash) {
  if (
    typeof password !== "string" ||
    typeof storedHash !== "string"
  ) {
    return false;
  }

  const parts = storedHash.split("$");

  if (parts.length !== 6 || parts[0] !== "scrypt") {
    return false;
  }

  const [, n, r, p, saltHex, hashHex] = parts;

  if (
    Number(n) !== SCRYPT_OPTIONS.N ||
    Number(r) !== SCRYPT_OPTIONS.r ||
    Number(p) !== SCRYPT_OPTIONS.p ||
    !/^[a-f0-9]{32}$/i.test(saltHex) ||
    !/^[a-f0-9]{128}$/i.test(hashHex)
  ) {
    return false;
  }

  try {
    const expected = Buffer.from(hashHex, "hex");

    const actual = await scryptAsync(
      password,
      Buffer.from(saltHex, "hex"),
      expected.length,
      SCRYPT_OPTIONS
    );

    return (
      actual.length === expected.length &&
      crypto.timingSafeEqual(actual, expected)
    );
  } catch {
    return false;
  }
}

function publicUser(user) {
  return {
    id: user.id,
    username: user.username,
    displayName: user.displayName,
    role: user.role,
    blueBadge: Boolean(user.blueBadge)
  };
}

async function findUserByUsername(username) {
  username = normalizeUsername(username);

  if (!validUsername(username)) {
    return null;
  }

  const users = await storage.readData("users");

  return users.find(
    user => normalizeUsername(user.username) === username
  ) || null;
}

async function registerUser(username, password) {
  username = normalizeUsername(username);

  if (!validUsername(username)) {
    throw new Error("INVALID_USERNAME");
  }

  if (!validPassword(password)) {
    throw new Error("INVALID_PASSWORD");
  }

  if (isReservedUsername(username)) {
    throw new Error("USERNAME_RESERVED");
  }

  const passwordHash = await hashPassword(password);

  const user = {
    id: crypto.randomUUID(),
    email: null,
    username,
    displayName: username,
    passwordHash,
    role: "USER",
    permissions: [],
    blueBadge: false,
    status: "ACTIVE",
    createdAt: new Date().toISOString()
  };

  await storage.addUserIfUsernameAvailable(user);

  return publicUser(user);
}

async function loginWithPassword(username, password) {
  username = normalizeUsername(username);

  if (!validUsername(username)) {
    throw new Error("INVALID_CREDENTIALS");
  }

  if (
    typeof password !== "string" ||
    password.length === 0 ||
    password.length > PASSWORD_MAX_LENGTH ||
    Buffer.byteLength(password, "utf8") > 512
  ) {
    throw new Error("INVALID_CREDENTIALS");
  }

  const user = await findUserByUsername(username);

  if (!user || user.status !== "ACTIVE" || !user.passwordHash) {
    throw new Error("INVALID_CREDENTIALS");
  }

  const valid = await verifyPassword(password, user.passwordHash);

  if (!valid) {
    throw new Error("INVALID_CREDENTIALS");
  }

  const token = createToken(user.id);

  return {
    token,
    expiresIn: TOKEN_TTL,
    user: publicUser(user)
  };
}

module.exports = {
  normalizeUsername,
  validUsername,
  validPassword,
  findUserByUsername,
  registerUser,
  loginWithPassword,
  createToken
};
