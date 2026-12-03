
const auth = require("./auth");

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
  let record = ipRequests.get(ip);

  if (!record || now - record.start >= WINDOW_MS) {
    record = {
      start: now,
      count: 0
    };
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

async function handleApi(req, res) {
  const url = new URL(req.url, "http://localhost");

  if (!url.pathname.startsWith("/api/")) {
    return false;
  }

  if (req.method !== "POST") {
    sendJson(res, 405, {
      error: "METHOD_NOT_ALLOWED"
    });
    return true;
  }

  if (url.pathname !== "/api/auth/login") {
    sendJson(res, 404, {
      error: "API_NOT_FOUND"
    });
    return true;
  }

  const ip = req.socket.remoteAddress || "unknown";

  if (!checkRateLimit(ip)) {
    sendJson(res, 429, {
      error: "RATE_LIMITED"
    });
    return true;
  }

  let body;

  try {
    body = await readBody(req);
  } catch (error) {
    const status =
      error.message === "BODY_TOO_LARGE" ? 413 : 400;

    sendJson(res, status, {
      error: error.message === "BODY_TOO_LARGE"
        ? "BODY_TOO_LARGE"
        : "INVALID_JSON"
    });

    return true;
  }

  try {
    const result = await auth.loginWithUsername(
      body.username
    );

    sendJson(res, 200, {
      success: true,
      token: result.token,
      expiresIn: result.expiresIn,
      user: result.user
    });

    return true;

  } catch (error) {
    const knownErrors = {
      INVALID_USERNAME: 400,
      USERNAME_TAKEN: 409,
      ACCOUNT_NOT_ACTIVE: 403,
      TOKEN_SECRET_NOT_CONFIGURED: 503
    };

    const status = knownErrors[error.message] || 500;

    console.error("[HTM API]", error.message);

    sendJson(res, status, {
      error: status === 500
        ? "INTERNAL_SERVER_ERROR"
        : error.message
    });

    return true;
  }
}

module.exports = {
  handleApi
};
