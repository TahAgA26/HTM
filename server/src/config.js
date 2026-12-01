
const path = require("node:path");

function getNumber(name, fallback, min, max) {
  const value = Number(process.env[name]);

  if (!Number.isInteger(value)) return fallback;

  return Math.min(max, Math.max(min, value));
}

const config = Object.freeze({
  appName: "HTM",
  version: "0.1.0",

  environment: process.env.NODE_ENV || "development",

  host: process.env.HOST || "0.0.0.0",
  port: getNumber("PORT", 3000, 1, 65535),

  ownerEmail: String(
    process.env.HTM_OWNER_EMAIL || ""
  ).trim().toLowerCase(),

  security: {
    maxConnections: getNumber(
      "HTM_MAX_CONNECTIONS", 200, 1, 2000
    ),

    maxMessageSize: getNumber(
      "HTM_MAX_MESSAGE_SIZE", 64 * 1024, 1024, 1024 * 1024
    ),

    maxTextLength: getNumber(
      "HTM_MAX_TEXT_LENGTH", 16000, 100, 64000
    ),

    otpLength: 6,
    otpExpiryMs: 5 * 60 * 1000,
    otpResendDelayMs: 60 * 1000,
    otpMaxAttempts: 5
  },

  storage: {
    directory: path.join(__dirname, "../data"),
    collections: [
      "users",
      "admins",
      "audit"
    ]
  },

  websocket: {
    path: "/ws",
    heartbeatIntervalMs: 30000
  }
});

module.ex
  ports = config;
