
const crypto = require("node:crypto");
const storage = require("./storage");

const TOKEN_TTL = 7 * 24 * 60 * 60;

const USERNAME_PATTERN = /^[a-z][a-z0-9_]{2,29}$/;

function normalizeUsername(username) {
  return String(username || "").trim().toLowerCase();
}

function validUsername(username) {
  return USERNAME_PATTERN.test(username);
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

async function findUserByUsername(username) {
  username = normalizeUsername(username);

  const users = await storage.readData("users");

  return users.find(
    user => user.username === username
  ) || null;
}

async function registerUser(username) {
  username = normalizeUsername(username);

  if (!validUsername(username)) {
    throw new Error("INVALID_USERNAME");
  }

  const existingUser = await findUserByUsername(username);

  if (existingUser) {
    throw new Error("USERNAME_TAKEN");
  }

  const user = {
    id: crypto.randomUUID(),
    email: null,
    username,
    displayName: username,
    role: "USER",
    permissions: [],
    blueBadge: false,
    status: "ACTIVE",
    createdAt: new Date().toISOString()
  };

  await storage.addItem("users", user);

  return user;
}

async function loginWithUsername(username) {
  username = normalizeUsername(username);

  if (!validUsername(username)) {
    throw new Error("INVALID_USERNAME");
  }

  let user = await findUserByUsername(username);

  if (!user) {
    user = await registerUser(username);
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
  normalizeUsername,
  validUsername,
  findUserByUsername,
  registerUser,
  loginWi
    thUsername,
  createToken
};
