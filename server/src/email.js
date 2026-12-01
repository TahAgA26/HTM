
const RESEND_API = "https://api.resend.com/emails";

async function sendOtpEmail(email, code) {
  const apiKey = process.env.RESEND_API_KEY;
  const from = process.env.HTM_EMAIL_FROM;

  if (!apiKey || !from) {
    throw new Error("EMAIL_SERVICE_NOT_CONFIGURED");
  }

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new Error("INVALID_EMAIL");
  }

  if (!/^\d{6}$/.test(String(code))) {
    throw new Error("INVALID_OTP_CODE");
  }

  const response = await fetch(RESEND_API, {
    method: "POST",
    headers: {
      "Authorization": `Bearer ${apiKey}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      from,
      to: [email],
      subject: "Your HTM login code",
      text:
        `Your HTM verification code is: ${code}\n\n` +
        "This code expires in 5 minutes. " +
        "Do not share it with anyone."
    })
  });

  if (!response.ok) {
    const error = await response.text();

    console.error("[HTM Email] Sending failed:", error);

    throw new Error("EMAIL_SEND_FAILED");
  }

  return true;
}

module.exports = {
  sendO
  tpEmail
};
