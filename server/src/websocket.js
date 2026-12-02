
const WebSocket = require("ws");
const config = require("./config");
const storage = require("./storage");

const MAX_RECENT_MESSAGES = 500;
const DELIVERY_TIMEOUT = 2 * 60 * 1000;
const RATE_WINDOW = 10 * 1000;
const RATE_LIMIT = 30;

const onlineUsers = new Map();
const recentMessages = new Map();
const pendingDeliveries = new Map();
const rateLimits = new Map();

let server = null;

const MAX_CONNECTIONS = config.security.maxConnections;
const MAX_MESSAGE_SIZE = config.security.maxMessageSize;
const MAX_TEXT_LENGTH = config.security.maxTextLength;

function send(socket, data) {
  if (!socket || socket.readyState !== WebSocket.OPEN) {
    return false;
  }

  try {
    socket.send(JSON.stringify(data));
    return true;
  } catch {
    return false;
  }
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

  // پیام‌های تحویل‌نشده را برای تلاش مجدد آزاد می‌کنیم.
  for (const [key, delivery] of pendingDeliveries) {
    if (delivery.recipientSocket === socket) {
      pendingDeliveries.delete(key);
    }
  }
}

function cleanOldData() {
  const now = Date.now();

  for (const [key, delivery] of pendingDeliveries) {
    if (now - delivery.createdAt > DELIVERY_TIMEOUT) {
      pendingDeliveries.delete(key);
    }
  }

  for (const [key, time] of recentMessages) {
    if (now - time > 24 * 60 * 60 * 1000) {
      recentMessages.delete(key);
    }
  }

  for (const [key, limit] of rateLimits) {
    if (now - limit.startedAt > RATE_WINDOW * 2) {
      rateLimits.delete(key);
    }
  }
}

function allowMessage(userId) {
  const now = Date.now();
  let limit = rateLimits.get(userId);

  if (!limit || now - limit.startedAt >= RATE_WINDOW) {
    limit = {
      startedAt: now,
      count: 0
    };

    rateLimits.set(userId, limit);
  }

  limit.count++;

  return limit.count <= RATE_LIMIT;
}

function initializeWebSocket(httpServer, authenticate) {
  server = new WebSocket.Server({
    server: httpServer,
    path: config.websocket.path,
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

    socket.on("message", async raw => {
      let packet;

      try {
        packet = JSON.parse(raw.toString());
      } catch {
        send(socket, {
          type: "error",
          code: "INVALID_JSON"
        });
        return;
      }

      if (!packet || typeof packet !== "object" || Array.isArray(packet)) {
        return;
      }

      if (packet.type === "message") {
        await handleMessage(userId, socket, packet);
        return;
      }

      if (packet.type === "delivered") {
        handleDelivery(userId, socket, packet);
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

async function handleMessage(senderId, socket, packet) {
  const { id, to, content } = packet;

  if (
    typeof id !== "string" ||
    !/^[a-zA-Z0-9_-]{1,100}$/.test(id) ||
    typeof to !== "string" ||
    to.length > 100 ||
    to === senderId ||
    typeof content !== "string" ||
    content.length === 0 ||
    content.length > MAX_TEXT_LENGTH
  ) {
    send(socket, {
      type: "error",
      code: "INVALID_MESSAGE",
      id
    });
    return;
  }

  if (!allowMessage(senderId)) {
    send(socket, {
      type: "error",
      code: "RATE_LIMITED",
      id
    });
    return;
  }

  cleanOldData();

  const key = `${senderId}:${id}`;

  if (recentMessages.has(key)) {
    send(socket, {
      type: "ack",
      id,
      status: "delivered",
      duplicate: true
    });
    return;
  }

  if (pendingDeliveries.has(key)) {
    send(socket, {
      type: "ack",
      id,
      status: "pending",
      duplicate: true
    });
    return;
  }

  // فقط کاربران فعال می‌توانند پیام دریافت کنند.
  const users = await storage.readData("users");

  const recipientUser = users.find(
    user => user.id === to && user.status === "ACTIVE"
  );

  if (!recipientUser) {
    send(socket, {
      type: "error",
      code: "INVALID_RECIPIENT",
      id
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

  const delivery = {
    senderId,
    recipientId: to,
    senderSocket: socket,
    recipientSocket: recipient,
    createdAt: Date.now()
  };

  pendingDeliveries.set(key, delivery);

  const sent = send(recipient, {
    type: "message",
    id,
    from: senderId,
    content,
    sentAt: new Date().toISOString()
  });

  if (!sent) {
    pendingDeliveries.delete(key);

    send(socket, {
      type: "error",
      code: "DELIVERY_FAILED",
      id
    });
    return;
  }

  send(socket, {
    type: "ack",
    id,
    status: "pending"
  });
}

function handleDelivery(recipientId, socket, packet) {
  const { id, from } = packet;

  if (
    typeof id !== "string" ||
    typeof from !== "string"
  ) {
    return;
  }

  const key = `${from}:${id}`;
  const delivery = pendingDeliveries.get(key);

  if (!delivery) return;

  if (
    delivery.recipientId !== recipientId ||
    delivery.recipientSocket !== socket
  ) {
    return;
  }

  pendingDeliveries.delete(key);
  recentMessages.set(key, Date.now());

  while (recentMessages.size > MAX_RECENT_MESSAGES) {
    const oldest = recentMessages.keys().next().value;
    recentMessages.delete(oldest);
  }

  send(delivery.senderSocket, {
    type: "ack",
    id,
    status: "delivered"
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
  onlineUsers.clear();
  pendingDeliveries.clear();
  rateLimits.clear();
}

module.exports = {
  initializeWebSocket,
  isOnline,
  getOnlineCount,
  shutdownWebSocket
};
