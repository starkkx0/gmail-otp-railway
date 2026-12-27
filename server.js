const express = require("express");
const rateLimit = require("express-rate-limit");
const nodemailer = require("nodemailer");
const crypto = require("crypto");

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: "10kb" }));
app.use(express.static("public"));

const PORT = process.env.PORT || 3000;
const OTP_TTL_MS = 5 * 60 * 1000;
const otpStore = new Map();

const sendLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 5, standardHeaders: true, legacyHeaders: false });
const verifyLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false });

function validEmail(email) {
  return typeof email === "string" && email.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}
function hashOtp(email, otp) {
  return crypto.createHmac("sha256", process.env.OTP_SECRET).update(`${email}:${otp}`).digest("hex");
}
function safeEqual(a, b) {
  const x = Buffer.from(a, "hex"), y = Buffer.from(b, "hex");
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
function mailer() {
  return nodemailer.createTransport({
    service: "gmail",
    auth: { user: process.env.GMAIL_USER, pass: process.env.GMAIL_APP_PASSWORD }
  });
}

app.post("/api/send-otp", sendLimiter, async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  if (!validEmail(email)) return res.status(400).json({ error: "Enter a valid email address." });
  if (!process.env.GMAIL_USER || !process.env.GMAIL_APP_PASSWORD || !process.env.OTP_SECRET)
    return res.status(503).json({ error: "Email service is not configured yet." });

  const otp = String(crypto.randomInt(100000, 1000000));
  const expiresAt = Date.now() + OTP_TTL_MS;
  otpStore.set(email, { hash: hashOtp(email, otp), expiresAt, attempts: 0 });

  try {
    await mailer().sendMail({
      from: `"Email Verification" <${process.env.GMAIL_USER}>`,
      to: email,
      subject: "Your verification code",
      text: `Your verification code is ${otp}. It expires in 5 minutes. If you did not request this, ignore this email.`,
      html: `<div style="font-family:Arial,sans-serif;max-width:480px;margin:auto;padding:24px"><h2>Email verification</h2><p>Your one-time verification code is:</p><div style="font-size:32px;font-weight:bold;letter-spacing:8px;padding:16px 0">${otp}</div><p>This code expires in 5 minutes. Do not share it with anyone.</p></div>`
    });
    res.json({ message: "OTP sent. Check your inbox." });
  } catch (err) {
    otpStore.delete(email);
    console.error("Email send failed:", err.message);
    res.status(502).json({ error: "Could not send email. Check Gmail configuration." });
  }
});

app.post("/api/verify-otp", verifyLimiter, (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const otp = String(req.body.otp || "").trim();
  if (!validEmail(email) || !/^\d{6}$/.test(otp))
    return res.status(400).json({ error: "Enter a valid email and 6-digit code." });

  const record = otpStore.get(email);
  if (!record) return res.status(400).json({ error: "No active code. Request a new OTP." });
  if (Date.now() > record.expiresAt) {
    otpStore.delete(email);
    return res.status(400).json({ error: "Code expired. Request a new OTP." });
  }
  if (record.attempts >= 5) {
    otpStore.delete(email);
    return res.status(429).json({ error: "Too many attempts. Request a new OTP." });
  }
  record.attempts += 1;
  if (!safeEqual(record.hash, hashOtp(email, otp)))
    return res.status(400).json({ error: "Incorrect code. Try again." });

  otpStore.delete(email);
  res.json({ verified: true, message: "Email verified successfully." });
});

app.get("/health", (_req, res) => res.json({ ok: true }));
app.listen(PORT, "0.0.0.0", () => console.log(`Gmail OTP app listening on ${PORT}`));
