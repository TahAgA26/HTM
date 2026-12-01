
const http = require("node:http");
const crypto = require("node:crypto");
const WebSocket = require("ws");


const http = require("node:http");
const crypto = require("node:crypto");

const config = require("./config");
const storage = require("./storage");
const websocket = require("./websocket");

const TOKEN_SECRET = process.env.HTM_TOKEN_SECRET || "";

const server = http.createServer((req, res) => {
  res.setHeader("Content-Type", "application/json; charset=utf-8");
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
});

function verifyToken(request) {
  if (!TOKEN_SECRET || TOKEN_SECRET.length < 32) {
    throw new Error("TOKEN_SECRET_NOT_CONFIGURED");
  }

  const header = request.headers.authorization || "";
  const match = header.match(/^Bearer ([A-Za-z0-9._-]+)$/);

  if (!match) {
    throw new Error("MISSING_TOKEN");
  }

  const token = match[1];
  const parts = token.split(".");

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
    item => item.id === userId && item.status === "ACTIVE"
  );

  if (!user) {
    throw new Error("USER_NOT_ACTIVE");
  }

  return user.id;
}

async function startServer() {
  await storage.initializeStorage();

  websocket.initializeWebSocket(server, authenticate);

  server.listen(config.port, config.host, () => {
    console.log("--------------------------------");
    console.log(" HTM SERVER STARTED");
    console.log("--------------------------------");
    console.log("Version:", config.version);
    console.log("Environment:", config.environment);
    console.log("Address:", config.host);
    console.log("Port:", config.port);
    console.log("Health: /health");
    console.log("--------------------------------");
  });
}

function shutdown() {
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

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);

process.on("unhandledRejection", error => {
  console.error("[HTM] Unhandled rejection:", error);
});

startServer().catch(error => {
  console.error("[HTM] Startup failed:", error);
  process.exit(1);
});
