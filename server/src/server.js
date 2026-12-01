
const http = require("node:http");
const crypto = require("node:crypto");
const WebSocket = require("ws");

const PORT = process.env.PORT || 3000;
const MAX_CONNECTIONS = 200;

const clients = new Map();

const server = http.createServer((req, res) => {
  if (req.url === "/health") {
    res.writeHead(200, {
      "Content-Type": "application/json"
    });

    return res.end(JSON.stringify({
      service: "HTM",
      version: "0.1.0",
      status: "online",
      connections: clients.size,
      capacity: MAX_CONNECTIONS
    }));
  }

  res.writeHead(200, {
    "Content-Type": "text/plain"
  });

  res.end("HTM Server is running!");
});

const wss = new WebSocket.Server({
  server,
  path: "/ws",
  maxPayload: 4096,
  perMessageDeflate: false
});

function send(ws, data) {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(data));
  }
}

wss.on("connection", (ws, req) => {
  if (clients.size >= MAX_CONNECTIONS) {
    send(ws, {
      type: "error",
      message: "Server is full"
    });

    ws.close(1013, "Server capacity reached");
    return;
  }

  const clientId = crypto.randomUUID();

  clients.set(clientId, {
    id: clientId,
    socket: ws,
    connectedAt: Date.now()
  });

  console.log("Client connected:", clientId);

  send(ws, {
    type: "welcome",
    server: "HTM",
    clientId,
    version: "0.1.0"
  });

  ws.on("message", (raw) => {
    let packet;

    try {
      packet = JSON.parse(raw.toString());
    } catch {
      return send(ws, {
        type: "error",
        message: "Invalid JSON"
      });
    }

    if (!packet || typeof packet.type !== "string") {
      return send(ws, {
        type: "error",
        message: "Invalid packet"
      });
    }

    send(ws, {
      type: "received",
      originalType: packet.type,
      timestamp: Date.now()
    });
  });

  ws.on("close", () => {
    clients.delete(clientId);
    console.log("Client disconnected:", clientId);
  });

  ws.on("error", (err) => {
    console.error("WebSocket error:", err.message);
  });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log("--------------------------------");
  console.log("HTM SERVER 0.1.0");
  console.log("Port:", PORT);
  console.log("WebSocket: /ws");
  console.log("Max connections:", MAX_CONNECTIONS);
  console.log("------------------
       --------------");
});
