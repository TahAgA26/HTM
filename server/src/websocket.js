
const WebSocket = require("ws");
const crypto = require("node:crypto");

const MAX_CONNECTIONS = 200;
const MAX_MESSAGE_SIZE = 64 * 1024;
const MAX_RECENT_MESSAGES = 500;

const onlineUsers = new Map();
const recentMessages = new Map();

let server = null;

function send(socket, data) {
  if (socket.readyState !== WebSocket.OPEN) return;

  socket.send(JSON.stringify(data));
}

function broadcastStatus(userId, online) {
  for (const [id, socket] of onlineUsers) {
    if (id === userId) continue;

    send(socket, {
      type: "presence",
      userId,
      online
    });
  }
}

function removeConnection(userId, socket) {
  if (onlineUsers.get(userId) !== socket) return;

  onlineUsers.delete(userId);
  broadcastStatus(userId, false);
}

function rememberMessage(id) {
  recentMessages.set(id, Date.now());

  while (recentMessages.size > MAX_RECENT_MESSAGES) {
    const oldest = recentMessages.keys().next().value;
    recentMessages.delete(oldest);
  }
}

function initializeWebSocket(httpServer, authenticate) {
  server = new WebSocket.Server({
    server: httpServer,
    path: "/ws",
    maxPayload: MAX_MESSAGE_SIZE
  });

  server.on("connection", async (socket, request) => {
    if (server.clients.size > MAX_CONNECTIONS) {
      socket.close(1013, "Server busy");
      return;
    }

    let userId;

    try {
      userId = await authenticate(request);
    } catch {
      socket.close(1008, "Authentication failed");
      return;
    }

    if (!userId || typeof userId !== "string") {
      socket.close(1008, "Unauthorized");
      return;
    }

    const oldSocket = onlineUsers.get(userId);

    if (oldSocket) {
      oldSocket.close(4001, "New connection opened");
    }

    onlineUsers.set(userId, socket);

    send(socket, {
      type: "connected",
      userId
    });

    broadcastStatus(userId, true);

    socket.on("message", raw => {
      let packet;

      try {
        packet = JSON.parse(raw.toString());
      } catch {
        send(socket, { type: "error", code: "INVALID_JSON" });
        return;
      }

      if (!packet || typeof packet !== "object") return;

      if (packet.type === "message") {
        handleMessage(userId, socket, packet);
        return;
      }

      if (packet.type === "ping") {
        send(socket, { type: "pong" });
      }
    });

    socket.on("close", () => {
      removeConnection(userId, socket);
    });

    socket.on("error", () => {
      removeConnection(userId, socket);
    });
  });

  return server;
}

function handleMessage(senderId, socket, packet) {
  const { id, to, content } = packet;

  if (
    typeof id !== "string" ||
    id.length > 100 ||
    typeof to !== "string" ||
    to.length > 100 ||
    typeof content !== "string" ||
    content.length > 16000
  ) {
    send(socket, {
      type: "error",
      code: "INVALID_MESSAGE"
    });
    return;
  }

  if (recentMessages.has(id)) {
    send(socket, {
      type: "ack",
      id,
      duplicate: true
    });
    return;
  }

  const recipient = onlineUsers.get(to);

  if (!recipient) {
    send(socket, {
      type: "error",
      code: "RECIPIENT_OFFLINE",
      id
    });
    return;
  }

  rememberMessage(id);

  send(recipient, {
    type: "message",
    id,
    from: senderId,
    content,
    sentAt: new Date().toISOString()
  });

  send(socket, {
    type: "ack",
    id
  });
}

function isOnline(userId) {
  return onlineUsers.has(userId);
}

function getOnlineCount() {
  return onlineUsers.size;
}

function shutdownWebSocket() {
  if (!server) return;

  for (const socket of server.clients) {
    socket.close(1001, "Server shutting down");
  }

  server.close();
}

module.exports = {
  initializeWebSocket,
  isOnline,
  getOnlineCount,
  shutdownWebSocket
};
  
