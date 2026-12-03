const http = require("node:http");
const crypto = require("node:crypto");
const config = require("./config");
const storage = require("./storage");
const websocket = require("./websocket");
const auth = require("./auth");

const TOKEN_SECRET = process.env.HTM_TOKEN_SECRET || "";
const ipRequests = new Map();
const WINDOW_MS = 60 * 1000;
const MAX_REQUESTS = 30;
const MAX_BODY_SIZE = 16 * 1024;

function sendJson(res, status, data) {
  if (res.headersSent || res.destroyed) return;
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  });
  res.end(JSON.stringify(data));
}

function checkRateLimit(ip) {
  const now = Date.now();
  for (const [key, record] of ipRequests) {
    if (now - record.start >= WINDOW_MS) ipRequests.delete(key);
  }
  let record = ipRequests.get(ip);
  if (!record) record = { start: now, count: 0 };
  record.count++;
  ipRequests.set(ip, record);
  return record.count <= MAX_REQUESTS;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    let size = 0;
    let rejected = false;
    req.on("data", chunk => {
      if (rejected) return;
      size += chunk.length;
      if (size > MAX_BODY_SIZE) {
        rejected = true;
        reject(new Error("BODY_TOO_LARGE"));
        req.destroy();
        return;
      }
      body += chunk.toString("utf8");
    });
    req.on("end", () => {
      if (rejected) return;
      try {
        const value = JSON.parse(body || "{}");
        if (!value || typeof value !== "object" || Array.isArray(value)) {
          reject(new Error("INVALID_JSON"));
        } else resolve(value);
      } catch {
        reject(new Error("INVALID_JSON"));
      }
    });
    req.on("error", error => {
      if (!rejected) reject(error);
    });
  });
}

function verifyToken(request) {
  if (TOKEN_SECRET.length < 32) throw new Error("TOKEN_SECRET_NOT_CONFIGURED");
  const header = request.headers.authorization || "";
  const match = header.match(/^Bearer ([A-Za-z0-9._-]+)$/);
  if (!match) throw new Error("MISSING_TOKEN");
  const parts = match[1].split(".");
  if (parts.length !== 2) throw new Error("INVALID_TOKEN");

  const [payload, signature] = parts;
  const expected = crypto.createHmac("sha256", TOKEN_SECRET)
    .update(payload).digest("hex");
  const receivedBuffer = Buffer.from(signature);
  const expectedBuffer = Buffer.from(expected);
  if (receivedBuffer.length !== expectedBuffer.length ||
      !crypto.timingSafeEqual(receivedBuffer, expectedBuffer)) {
    throw new Error("INVALID_TOKEN");
  }

  let data;
  try {
    data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
  } catch {
    throw new Error("INVALID_TOKEN");
  }
  if (!data || typeof data.sub !== "string" ||
      typeof data.exp !== "number" ||
      data.exp <= Math.floor(Date.now() / 1000)) {
    throw new Error("INVALID_TOKEN");
  }
  return data.sub;
}

async function authenticate(request) {
  const userId = verifyToken(request);
  const users = await storage.readData("users");
  const user = users.find(x => x.id === userId && x.status === "ACTIVE");
  if (!user) throw new Error("USER_NOT_ACTIVE");
  return user.id;
}

function publicUser(user) {
  return {
    id: user.id,
    username: user.username,
    displayName: user.displayName || user.username,
    role: user.role || "USER",
    blueBadge: Boolean(user.blueBadge)
  };
}

function errorResult(error) {
  const errors = {
    INVALID_USERNAME: [400, "INVALID_USERNAME"],
    INVALID_PASSWORD: [400, "INVALID_PASSWORD"],
    INVALID_CREDENTIALS: [401, "INVALID_CREDENTIALS"],
    USERNAME_TAKEN: [409, "USERNAME_TAKEN"],
    USERNAME_RESERVED: [409, "USERNAME_RESERVED"],
    MISSING_TOKEN: [401, "MISSING_TOKEN"],
    INVALID_TOKEN: [401, "INVALID_TOKEN"],
    USER_NOT_ACTIVE: [403, "USER_NOT_ACTIVE"],
    TOKEN_SECRET_NOT_CONFIGURED: [503, "TOKEN_SECRET_NOT_CONFIGURED"]
  };
  return errors[error.message] || [500, "INTERNAL_SERVER_ERROR"];
}

async function handleApi(req, res, url) {
  if (!url.pathname.startsWith("/api/")) return false;
  const ip = req.socket.remoteAddress || "unknown";
  if (!checkRateLimit(ip)) {
    sendJson(res, 429, { error: "RATE_LIMITED" });
    return true;
  }

  if (url.pathname === "/api/auth/register" ||
      url.pathname === "/api/auth/login") {
    if (req.method !== "POST") {
      sendJson(res, 405, { error: "METHOD_NOT_ALLOWED" });
      return true;
    }
    if (!req.headers["content-type"]?.includes("application/json")) {
      sendJson(res, 415, { error: "UNSUPPORTED_CONTENT_TYPE" });
      return true;
    }

    let body;
    try {
      body = await readBody(req);
    } catch (error) {
      const large = error.message === "BODY_TOO_LARGE";
      sendJson(res, large ? 413 : 400,
        { error: large ? "BODY_TOO_LARGE" : "INVALID_JSON" });
      return true;
    }

    try {
      if (url.pathname === "/api/auth/register") {
        const user = await auth.registerUser(body.username, body.password);
        sendJson(res, 201, { success: true, user });
      } else {
        const result = await auth.loginWithPassword(body.username, body.password);
        sendJson(res, 200, {
          success: true,
          token: result.token,
          expiresIn: result.expiresIn,
          user: result.user
        });
      }
    } catch (error) {
      const [status, code] = errorResult(error);
      if (status === 500) console.error("[HTM Auth]", error);
      sendJson(res, status, { error: code });
    }
    return true;
  }

  if (url.pathname === "/api/users") {
    if (req.method !== "GET") {
      sendJson(res, 405, { error: "METHOD_NOT_ALLOWED" });
      return true;
    }
    try {
      const currentUserId = await authenticate(req);
      const users = await storage.readData("users");
      const result = users
        .filter(user => user.status === "ACTIVE" && user.id !== currentUserId)
        .map(user => ({
          ...publicUser(user),
          online: websocket.isOnline(user.id)
        }));
      sendJson(res, 200, { success: true, users: result });
    } catch (error) {
      const [status, code] = errorResult(error);
      if (status === 500) console.error("[HTM Users]", error);
      sendJson(res, status, { error: code });
    }
    return true;
  }

  sendJson(res, 404, { error: "API_NOT_FOUND" });
  return true;
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, "http://localhost");
    if (await handleApi(req, res, url)) return;

    if (req.method === "GET" && url.pathname === "/health") {
      return sendJson(res, 200, {
        app: config.appName,
        version: config.version,
        status: "online",
        connections: websocket.getOnlineCount()
      });
    }
    if (req.method === "GET" && url.pathname === "/") {
      return sendJson(res, 200, {
        name: config.appName,
        version: config.version,
        message: "HTM Server is running"
      });
    }
    sendJson(res, 404, { error: "NOT_FOUND" });
  } catch (error) {
    console.error("[HTM HTTP]", error);
    sendJson(res, 500, { error: "INTERNAL_SERVER_ERROR" });
  }
});

async function startServer() {
  await storage.initializeStorage();
  websocket.initializeWebSocket(server, authenticate);
  server.listen(config.port, config.host, () => {
    console.log("HTM SERVER STARTED");
    console.log("Version:", config.version, "| Port:", config.port);
    console.log("Endpoints: POST /api/auth/register, POST /api/auth/login, GET /api/users");
  });
}

let shuttingDown = false;
function shutdown() {
  if (shuttingDown) return;
  shuttingDown = true;
  websocket.shutdownWebSocket();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 10000).unref();
}

server.on("error", error => console.error("[HTM] Server error:", error));
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
process.on("unhandledRejection", error =>
  console.error("[HTM] Unhandled rejection:", error));

startServer().catch(error => {
  console.error("[HTM] Startup failed:", error);
  process.exit(1);
});
