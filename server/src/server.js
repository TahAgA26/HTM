
const http = require("node:http");
const crypto = require("node:crypto");

const config = require("./config");
const storage = require("./storage");
const websocket = require("./websocket");
const routes = require("./routes");

const TOKEN_SECRET = process.env.HTM_TOKEN_SECRET || "";

function verifyToken(request) {
  if (TOKEN_SECRET.length < 32) {
    throw new Error("TOKEN_SECRET_NOT_CONFIGURED");
  }

  const header = request.headers.authorization || "";
  const match = header.match(/^Bearer ([A-Za-z0-9._-]+)$/);

  if (!match) {
    throw new Error("MISSING_TOKEN");
  }

  const parts = match[1].split(".");

  if (parts.length !== 2) {
    throw new Error("INVALID_TOKEN");
  }

  const [payload, signature] = parts;

  const expected = crypto
    .createHmac("sha256", TOKEN_SECRET)
    .update(payload)
    .digest("hex");

  const receivedBuffer = Buffer.from(signature);
  const expectedBuffer = Buffer.from(expected);

  if (
    receivedBuffer.length !== expectedBuffer.length ||
    !crypto.timingSafeEqual(receivedBuffer, expectedBuffer)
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
    throw new Error("EXPIRED_TOKEN");
  }

  return data.sub;
}

async function authenticate(request) {
  const userId = verifyToken(request);
  const users = await storage.readData("users");

  const user = users.find(
    item =>
      item.id === userId &&
      item.status === "ACTIVE"
  );

  if (!user) {
    throw new Error("USER_NOT_ACTIVE");
  }

  return user.id;
}

const server = http.createServer(async (req, res) => {
  try {
    const handled = await routes.handleApi(req, res);

    if (handled) return;

    res.setHeader(
      "Content-Type",
      "application/json; charset=utf-8"
    );

    res.setHeader("X-Content-Type-Options", "nosniff");

    if (req.method === "GET" && req.url === "/health") {
      res.writeHead(200);

      return res.end(JSON.stringify({
        app: config.appName,
        version: config.version,
        status: "online",
        connections: websocket.getOnlineCount()
      }));
    }

    if (req.method === "GET" && req.url === "/") {
      res.writeHead(200);

      return res.end(JSON.stringify({
        name: config.appName,
        version: config.version,
        message: "HTM Server is running"
      }));
    }

    res.writeHead(404);
    res.end(JSON.stringify({
      error: "NOT_FOUND"
    }));

  } catch (error) {
    console.error("[HTM HTTP]", error);

    if (!res.headersSent) {
      res.writeHead(500, {
        "Content-Type": "application/json"
      });
    }

    if (!res.destroyed) {
      res.end(JSON.stringify({
        error: "INTERNAL_SERVER_ERROR"
      }));
    }
  }
});

async function startServer() {
  await storage.initializeStorage();

  websocket.initializeWebSocket(
    server,
    authenticate
  );

  server.listen(config.port, config.host, () => {
    console.log("--------------------------------");
    console.log(" HTM SERVER STARTED");
    console.log("--------------------------------");
    console.log("Version:", config.version);
    console.log("Environment:", config.environment);
    console.log("Port:", config.port);
    console.log("Health: /health");
    console.log("Auth API: /api/auth");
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

  setTimeout(() => {
    process.exit(1);
  }, 10000).unref();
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
    
