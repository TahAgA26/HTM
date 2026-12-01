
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

  if (!record || now - record.start > WINDOW_MS) {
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

    req.on("data", chunk => {
      size += chunk.length;

      if (size > MAX_BODY_SIZE) {
        reject(new Error("BODY_TOO_LARGE"));
        req.destroy();
        return;
      }

      body += chunk.toString("utf8");
    });

    req.on("end", () => {
      try {
        resolve(JSON.parse(body || "{}"));
      } catch {
        reject(new Error("INVALID_JSON"));
      }
    });

    req.on("error", reject);
  });
}

async function handleApi(req, res) {
  const url = new URL(
    req.url,
    "http://localhost"
  );

  if (!url.pathname.startsWith("/api/")) {
    return false;
  }

  if (req.method !== "POST") {
    sendJson(res, 405, {
      error: "METHOD_NOT_ALLOWED"
    });
    return true;
  }

  if (!checkRateLimit(req.socket.remoteAddress || "unknown")) {
    sendJson(res, 429, {
      error: "RATE_LIMITED"
    });
    return true;
  }

  let body;

  try {
    body = await readBody(req);
  } catch (error) {
    sendJson(
      res,
      error.message === "BODY_TOO_LARGE" ? 413 : 400,
      { error: error.message }
    );
    return true;
  }

  try {
    if (url.pathname === "/api/auth/request-otp") {
      const result = await auth.requestOtp(body.email);

      sendJson(res, 200, {
        success: true,
        message: result.message,
        expiresIn: result.expiresIn
      });

      return true;
    }

    if (url.pathname === "/api/auth/verify-otp") {
      const email = auth.normalizeEmail(body.email);

      if (!/^\d{6}$/.test(String(body.code || ""))) {
        sendJson(res, 400, {
          error: "INVALID_OTP"
        });
        return true;
      }

      const existingUser = await auth.findUserByEmail(email);

      let profile = {};

      if (!existingUser) {
        profile = {
          username: body.username,
          displayName: body.displayName
        };
      }

      const result = await auth.completeLogin(
        email,
        body.code,
        profile
      );

      sendJson(res, 200, {
        success: true,
        token: result.token,
        expiresIn: result.expiresIn,
        user: result.user
      });

      return true;
    }

    sendJson(res, 404, {
      error: "API_NOT_FOUND"
    });

    return true;

  } catch (error) {
    const knownErrors = {
      INVALID_EMAIL: 400,
      INVALID_USERNAME: 400,
      INVALID_DISPLAY_NAME: 400,
      INVALID_OTP: 401,
      OTP_NOT_FOUND: 401,
      OTP_EXPIRED: 401,
      OTP_COOLDOWN: 429,
      TOO_MANY_ATTEMPTS: 429,
      EMAIL_ALREADY_REGISTERED: 409,
      USERNAME_TAKEN: 409,
      ACCOUNT_NOT_ACTIVE: 403,
      EMAIL_SEND_FAILED: 503,
      EMAIL_SERVICE_NOT_CONFIGURED: 503,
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
    
