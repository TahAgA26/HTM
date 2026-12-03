
const http = require("node:http");
const crypto = require("node:crypto");

const config = require("./config");
const storage = require("./storage");
const websocket = require("./websocket");
const auth = require("./auth");

const TOKEN_SECRET = process.env.HTM_TOKEN_SECRET || "";

const ipRequests = new Map();
const WINDOW_MS = 60 * 1000;
const MAX_REQUESTS = 10;
const MAX_BODY_SIZE = 16 * 1024;

function sendJson(res, status, data) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  });

  res.end(JSON.stringify(data));
}

function checkRateLimit(ip) {
  const now = Date.now();

  // پاک‌سازی رکوردهای قدیمی
  for (const [key, record] of ipRequests) {
    if (now - record.start >= WINDOW_MS) {
      ipRequests.delete(key);
    }
  }

  let record = ipRequests.get(ip);

  if (!record) {
    record = { start: now, count: 0 };
  }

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
        return;
      }

      body += chunk.toString("utf8");
    });

    req.on("end", () => {
      if (rejected) return;

      try {
        resolve(JSON.parse(body || "{}"));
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
  if (TOKEN_SECRET.length < 32) {
    throw new Error("TOKEN_SECRET_NOT_CONFIGURED");
  }

  const header = request.headers.authorization || "";
  const match = header.match(/^Bearer ([A-Za-z0-9._-]+)$/);

  if (!match) throw new Error("MISSING_TOKEN");

  const parts = match[1].split(".");
  if (parts.length !== 2) throw new Error("INVALID_TOKEN");

  const [payload, signature] = parts;

  const expected = crypto
    .createHmac("sha256", TOKEN_SECRET)
    .update(payload)
    .digest("hex");

  const received = Buffer.from(signature);
  const expectedBuffer = Buffer.from(expected);

  if (
    received.length !== expectedBuffer.length ||
    !crypto.timingSafeEqual(received, expectedBuffer)
  ) {
    throw new Error("INVALID_TOKEN");
  }

  let data;

  try {
    data = JSON.parse(
      Buffer.from(payload, "base64url").toString("utf8")
    );
  } catch {
    throw new Error("INVALID_TOKEN");
  }

  if (
    !data ||
    typeof data.sub !== "string" ||
    typeof data.exp !== "number" ||
    data.exp <= Math.floor(Date.now() / 1000)
  ) {
    throw new Error("INVALID_TOKEN");
  }

  return data.sub;
}

async function authenticate(request) {
  const userId = verifyToken(request);
  const users = await storage.readData("users");

  const user = users.find(
    item => item.id === userId && item.status === "ACTIVE"
  );

  if (!user) throw new Error("USER_NOT_ACTIVE");

  return user.id;
}

async function handleApi(req, res, url) {
  if (!url.pathname.startsWith("/api/")) {
    return false;
  }

  if (req.method !== "POST") {
    sendJson(res, 405, { error: "METHOD_NOT_ALLOWED" });
    return true;
  }

  if (url.pathname !== "/api/auth/login") {
    sendJson(res, 404, { error: "API_NOT_FOUND" });
    return true;
  }

  const ip = req.socket.remoteAddress || "unknown";

  if (!checkRateLimit(ip)) {
    sendJson(res, 429, { error: "RATE_LIMITED" });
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
    sendJson(
      res,
      error.message === "BODY_TOO_LARGE" ? 413 : 400,
      {
        error: error.message === "BODY_TOO_LARGE"
          ? "BODY_TOO_LARGE"
          : "INVALID_JSON"
      }
    );
    return true;
  }

  try {
    const result = await auth.loginWithUsername(body.username);

    sendJson(res, 200, {
      success: true,
      token: result.token,
      expiresIn: result.expiresIn,
      user: result.user
    });
  } catch (error) {
    const errors = {
      INVALID_USERNAME: 400,
      USERNAME_TAKEN: 409,
      ACCOUNT_NOT_ACTIVE: 403,
      TOKEN_SECRET_NOT_CONFIGURED: 503
    };

    const status = errors[error.message] || 500;

    console.error("[HTM API]", error.message);

    sendJson(res, status, {
      error: status === 500
        ? "INTERNAL_SERVER_ERROR"
        : error.message
    });
  }

  return true;
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, "http://localhost");

    if (await handleApi(req, res, url)) return;

    res.setHeader(
      "Content-Type",
      "application/json; charset=utf-8"
    );

    res.setHeader("X-Content-Type-Options", "nosniff");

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

    if (!res.headersSent && !res.destroyed) {
      sendJson(res, 500, {
        error: "INTERNAL_SERVER_ERROR"
      });
    }
  }
});

async function startServer() {
  await storage.initializeStorage();

  websocket.initializeWebSocket(server, authenticate);

  server.listen(config.port, config.host, () => {
    console.log("--------------------------------");
    console.log(" HTM SERVER STARTED");
    console.log("--------------------------------");
    console.log("Version:", config.version);
    console.log("Environment:", config.environment);
    console.log("Port:", config.port);
    console.log("Health: /health");
    console.log("Auth API: /api/auth/login");
    console.log("--------------------------------");
  });
}

let shuttingDown = false;

function shutdown() {
  if (shuttingDown) return;
  shuttingDown = true;

  console.log("[HTM] Shutting down...");

  websocket.shutdownWebSocket();

  server.close(() => {
    console.log("[HTM] Server stopped");
    process.exit(0);
  });

  setTimeout(() => process.exit(1), 10000).unref();
}

server.on("error", error => {
  console.error("[HTM] Server error:", error);
});

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);

process.on("unhandledRejection", error => {
  console.error("[HTM] Unhandled rejection:", error);
});

startServer().catch(error => {
  console.error("[HTM] Startup failed:", error);
  process.exit(1);
});
