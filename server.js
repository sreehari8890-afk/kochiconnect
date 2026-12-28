const express = require("express");
const http = require("http");
const path = require("path");
const crypto = require("crypto");
const { Server } = require("socket.io");
const { RtcTokenBuilder, RtcRole } = require("agora-token");
const { initDb, loadDb, saveDb, getDbMode, createPostgresStore } = require("./db");
const { sha256Hex } = require("./db_postgres");
const { createSecurityMonitor } = require("./security_monitor");
const { LEGAL_PAGES } = require("./legal_pages");

const pgStore = getDbMode() === "postgres" ? createPostgresStore() : null;
let runtimeAnonSecret = "";

function asyncRoute(fn) {
  return (req, res, next) => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };
}

function safeSocket(socket, errEvent, fn) {
  return (...args) => {
    Promise.resolve(fn(...args)).catch((err) => {
      console.error(`[Socket Error:${errEvent}]`, err?.message || err);
      if (errEvent) {
        socket.emit(errEvent, { message: "Temporary server error. Please try again." });
      }
    });
  };
}

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  pingInterval: 25000,
  pingTimeout: 20000,
});

io.use((socket, next) => {
  const origin = socket.handshake?.headers?.origin;
  const host = socket.handshake?.headers?.host;
  if (origin && !isAllowedBrowserOrigin(origin, host)) {
    securityMonitor.record({
      severity: "HIGH",
      category: "cswsh_origin_blocked",
      title: "Cross-origin Socket.IO handshake blocked",
      summary: "Blocked cross-origin Socket.IO handshake.",
      affectedSystem: "realtime_socket",
      actionTaken: "Socket connection rejected",
      targetRef: String(origin).slice(0, 80),
    });
    return next(new Error("Cross-origin socket connection rejected."));
  }
  return next();
});

app.disable("x-powered-by");
app.set("trust proxy", 1);

function isAllowedBrowserOrigin(originHeader, hostHeader) {
  if (!originHeader) return true;
  let originHost = "";
  try {
    originHost = new URL(String(originHeader)).host.toLowerCase();
  } catch {
    return false;
  }
  const cleanHost = String(hostHeader || "").split(",")[0].trim().toLowerCase();
  if (cleanHost && originHost === cleanHost) return true;
  const extra = String(process.env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  return extra.includes(String(originHeader).toLowerCase()) || extra.includes(originHost);
}

// Security headers + CSP + Cross-Origin guard for all HTTP responses
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "SAMEORIGIN");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("X-DNS-Prefetch-Control", "off");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin-allow-popups");
  res.setHeader(
    "Permissions-Policy",
    'camera=(), geolocation=(), usb=(), microphone=(self), payment=(self "https://checkout.razorpay.com")'
  );
  res.setHeader(
    "Content-Security-Policy",
    [
      "default-src 'self'",
      "script-src 'self' https://checkout.razorpay.com https://download.agora.io",
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
      "font-src 'self' https://fonts.gstatic.com data:",
      "img-src 'self' data: https:",
      "media-src 'self' blob:",
      "connect-src 'self' ws: wss: https://api.razorpay.com https://lumberjack.razorpay.com https://checkout.razorpay.com https://*.agora.io https://*.edge.agora.io https://*.sd-rtn.com wss://*.agora.io wss://*.edge.agora.io wss://*.sd-rtn.com",
      "frame-src 'self' https://api.razorpay.com https://checkout.razorpay.com",
      "object-src 'none'",
      "base-uri 'self'",
      "form-action 'self'",
      "frame-ancestors 'self'",
    ].join("; ")
  );
  if (process.env.NODE_ENV === "production" || req.secure || req.headers["x-forwarded-proto"] === "https") {
    res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  }
  if (req.method !== "GET" && req.method !== "HEAD" && req.method !== "OPTIONS" && req.path !== "/api/payments/webhook") {
    const secFetchSite = String(req.headers["sec-fetch-site"] || "").trim().toLowerCase();
    if (secFetchSite === "cross-site") {
      securityMonitor?.record({
        severity: "MEDIUM",
        category: "cross_origin_blocked",
        title: "Blocked cross-site HTTP request (Sec-Fetch-Site)",
        summary: `Rejected ${req.method} ${req.path} with Sec-Fetch-Site=cross-site`,
        affectedSystem: "http_csrf_guard",
        actionTaken: "Rejected with HTTP 403",
        ipHash: hashIpForModeration(getClientIp(req)),
      });
      return res.status(403).json({ error: "Cross-origin request blocked." });
    }
    let browserOrigin = req.headers.origin;
    if (!browserOrigin && req.headers.referer) {
      try {
        browserOrigin = new URL(String(req.headers.referer)).origin;
      } catch {
        browserOrigin = "invalid-referer";
      }
    }
    if (browserOrigin && !isAllowedBrowserOrigin(browserOrigin, req.headers.host)) {
      securityMonitor?.record({
        severity: "MEDIUM",
        category: "cross_origin_blocked",
        title: "Blocked cross-origin state-changing HTTP request",
        summary: `Rejected ${req.method} ${req.path} from mismatched origin/referer`,
        affectedSystem: "http_csrf_guard",
        actionTaken: "Rejected with HTTP 403",
        ipHash: hashIpForModeration(getClientIp(req)),
      });
      return res.status(403).json({ error: "Cross-origin request blocked." });
    }
    if (req.path.startsWith("/api/")) {
      const ctype = String(req.headers["content-type"] || "").toLowerCase();
      if (
        ctype.includes("application/x-www-form-urlencoded") ||
        ctype.includes("multipart/form-data") ||
        ctype.startsWith("text/plain")
      ) {
        return res.status(415).json({ error: "Use application/json for API requests." });
      }
    }
  }
  next();
});

// Razorpay webhook MUST receive unmodified raw bytes before express.json() parses body
app.post("/api/payments/webhook", express.raw({ type: "application/json", limit: "64kb" }), asyncRoute(handleRazorpayWebhook));

app.use(express.json({ limit: "64kb" }));

// Global lightweight API abuse throttle (180 requests / minute per IP, excluding webhook)
app.use("/api/", (req, res, next) => {
  if (req.path === "/payments/webhook") return next();
  const ip = getClientIp(req);
  const gLimit = checkRateLimit(ipRateLimits, `${ip}:api_global`, 180, 60 * 1000);
  if (!gLimit.allowed) {
    const count = securityMonitor?.trackAnomalyCount(`api_burst:${ip}`, 10 * 60 * 1000) || 1;
    if (count === 1 || count % 10 === 0) {
      securityMonitor?.record({
        severity: "MEDIUM",
        category: "api_rate_limit_burst",
        title: "API rate limit exceeded from IP",
        summary: `Blocked high-frequency API traffic on ${req.path}`,
        affectedSystem: "rate_limiter",
        actionTaken: "Throttled with HTTP 429",
        ipHash: hashIpForModeration(ip),
      });
    }
    return res.status(429).json({ error: "Too many requests. Please slow down." });
  }
  next();
});

app.get("/api/health", asyncRoute(async (_req, res) => {
  if (pgStore) {
    try {
      await pgStore.checkHealth();
    } catch {
      return res.status(503).json({ ok: false, mode: "postgres", dbOk: false });
    }
  }
  return res.json({ ok: true, mode: getDbMode(), dbOk: true });
}));

app.get("/terms", (_req, res) => res.type("html").send(LEGAL_PAGES.terms));
app.get("/privacy", (_req, res) => res.type("html").send(LEGAL_PAGES.privacy));
app.get("/refund", (_req, res) => res.type("html").send(LEGAL_PAGES.refund));
app.get("/contact", (_req, res) => res.type("html").send(LEGAL_PAGES.contact));

app.use(express.static(path.join(__dirname, "public")));

const PORT = process.env.PORT || 3000;
const IS_PRODUCTION = process.env.NODE_ENV === "production" || Boolean(process.env.RENDER);
const HOST_SHARE = 0.4; // 40% to host, 60% platform margin
const BILLING_INTERVAL_MS = 10000; // Bill every 10 seconds (cumulative pro-rated from ₹/min)
const RING_TIMEOUT_MS = Number(process.env.RING_TIMEOUT_MS) || 30000; // 30s ringing timeout
const MEDIA_CONNECT_TIMEOUT_MS = Number(process.env.MEDIA_CONNECT_TIMEOUT_MS) || 30000; // Grace timeout before audio connects
function resolveSignupBonus() {
  const raw = process.env.SIGNUP_BONUS_INR;
  if (raw === undefined || String(raw).trim() === "") {
    return IS_PRODUCTION ? 0 : 100;
  }
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed < 0 || parsed > 1000) {
    return 0;
  }
  const rounded = Number(parsed.toFixed(2));
  return rounded === parsed ? rounded : 0;
}

const SIGNUP_BONUS_INR = resolveSignupBonus();
const OTP_TTL_MS = 5 * 60 * 1000;
const OTP_COOLDOWN_MS = 30 * 1000;
const OTP_MAX_VERIFY_ATTEMPTS = 5;
const ADMIN_MAX_FAILURES = 5;
const ADMIN_LOCKOUT_MS = 15 * 60 * 1000;
const AGORA_APP_ID = String(process.env.AGORA_APP_ID || "").trim();
const AGORA_APP_CERT = String(process.env.AGORA_APP_CERTIFICATE || "").trim();
const AGORA_TOKEN_TTL_SEC = (() => {
  const n = Number(process.env.AGORA_TOKEN_TTL_SEC);
  return Number.isFinite(n) && n >= 60 && n <= 86400 ? Math.floor(n) : 3600;
})();
const AGORA_HEX_32 = /^[0-9a-fA-F]{32}$/;
const AGORA_VALID = (() => {
  if (!AGORA_APP_ID && !AGORA_APP_CERT) return false;
  if (!AGORA_HEX_32.test(AGORA_APP_ID) || !AGORA_HEX_32.test(AGORA_APP_CERT)) {
    console.error("[Agora] Invalid AGORA_APP_ID or AGORA_APP_CERTIFICATE (expected 32 hex chars). Agora disabled; using WebRTC.");
    return false;
  }
  return true;
})();
const DEFAULT_STUN_SERVERS = [
  { urls: "stun:stun.l.google.com:19302" },
  { urls: "stun:stun1.l.google.com:19302" },
  { urls: "stun:stun.cloudflare.com:3478" },
];
const TURN_URLS = String(process.env.TURN_URLS || "").trim();
const TURN_USERNAME = String(process.env.TURN_USERNAME || "").trim();
const TURN_CREDENTIAL = String(process.env.TURN_CREDENTIAL || "").trim();
const METERED_TURN_DOMAIN = String(process.env.METERED_TURN_DOMAIN || "").trim();
const METERED_TURN_API_KEY = String(process.env.METERED_TURN_API_KEY || "").trim();
const ICE_SERVERS_JSON = String(process.env.ICE_SERVERS_JSON || "").trim();
let dynamicTurnCache = { servers: [], expiresAt: 0 };
const RAZORPAY_KEY_ID = process.env.RAZORPAY_KEY_ID || "";
const RAZORPAY_KEY_SECRET = process.env.RAZORPAY_KEY_SECRET || "";
const RAZORPAY_WEBHOOK_SECRET = process.env.RAZORPAY_WEBHOOK_SECRET || "";
const RAZORPAY_API_BASE = process.env.RAZORPAY_API_BASE || "https://api.razorpay.com";
const FAST2SMS_API_URL = process.env.FAST2SMS_API_URL || "https://www.fast2sms.com/dev/bulkV2";
const FAST2SMS_TIMEOUT_MS = (() => {
  const n = Number(process.env.FAST2SMS_TIMEOUT_MS);
  return Number.isFinite(n) && n >= 200 && n <= 15000 ? Math.floor(n) : 8000;
})();
const FAST2SMS_API_KEY_REGEX = /^\S{16,256}$/;
const FAST2SMS_SENDER_ID_REGEX = /^[A-Za-z0-9]{3,6}$/;
const FAST2SMS_DLT_MESSAGE_ID_REGEX = /^[A-Za-z0-9_-]{1,32}$/;

function resolveFast2SmsDltConfig() {
  const apiKey = String(process.env.FAST2SMS_API_KEY || "").trim();
  const senderId = String(process.env.FAST2SMS_SENDER_ID || "").trim();
  const messageId = String(process.env.FAST2SMS_DLT_MESSAGE_ID || "").trim();
  const anySet = Boolean(apiKey || senderId || messageId);
  if (!anySet) {
    return { configured: false, partialOrInvalid: false, reason: "not_configured" };
  }
  const missing = [];
  if (!apiKey) missing.push("FAST2SMS_API_KEY");
  if (!senderId) missing.push("FAST2SMS_SENDER_ID");
  if (!messageId) missing.push("FAST2SMS_DLT_MESSAGE_ID");
  if (missing.length > 0) {
    return {
      configured: false,
      partialOrInvalid: true,
      reason: `missing_${missing.join("_").toLowerCase()}`,
    };
  }
  if (!FAST2SMS_API_KEY_REGEX.test(apiKey)) {
    return { configured: false, partialOrInvalid: true, reason: "invalid_api_key_format" };
  }
  if (!FAST2SMS_SENDER_ID_REGEX.test(senderId)) {
    return { configured: false, partialOrInvalid: true, reason: "invalid_sender_id_format" };
  }
  if (!FAST2SMS_DLT_MESSAGE_ID_REGEX.test(messageId)) {
    return { configured: false, partialOrInvalid: true, reason: "invalid_dlt_message_id_format" };
  }
  return {
    configured: true,
    partialOrInvalid: false,
    apiKey,
    senderId,
    messageId,
  };
}

const FAST2SMS_DLT_CONFIG = resolveFast2SmsDltConfig();
if (FAST2SMS_DLT_CONFIG.partialOrInvalid) {
  console.error(`[Fast2SMS] Incomplete or invalid DLT configuration (${FAST2SMS_DLT_CONFIG.reason}). SMS OTP delivery disabled.`);
}
const ALLOWED_TOPUP_PACKS = new Set([99, 299, 499]);

let db = pgStore ? { adminPin: process.env.ADMIN_PIN || "" } : loadDb();

function buildIceServers() {
  const servers = [...DEFAULT_STUN_SERVERS];
  if (ICE_SERVERS_JSON) {
    try {
      const parsed = JSON.parse(ICE_SERVERS_JSON);
      if (Array.isArray(parsed)) {
        for (const entry of parsed) {
          if (entry && (typeof entry.urls === "string" || Array.isArray(entry.urls))) {
            servers.push(entry);
          }
        }
      }
    } catch (err) {
      console.error("[WebRTC] Invalid ICE_SERVERS_JSON:", err.message);
    }
  }
  if (TURN_URLS) {
    const urls = TURN_URLS.split(",").map((u) => u.trim()).filter(Boolean);
    if (urls.length > 0) {
      const turnEntry = { urls };
      if (TURN_USERNAME) turnEntry.username = TURN_USERNAME;
      if (TURN_CREDENTIAL) turnEntry.credential = TURN_CREDENTIAL;
      servers.push(turnEntry);
    }
  }
  return servers;
}

async function getDynamicIceServers() {
  const baseServers = buildIceServers();
  if (!METERED_TURN_DOMAIN || !METERED_TURN_API_KEY) {
    return baseServers;
  }
  if (Date.now() < dynamicTurnCache.expiresAt && dynamicTurnCache.servers.length > 0) {
    return [...baseServers, ...dynamicTurnCache.servers];
  }
  try {
    const cleanDomain = METERED_TURN_DOMAIN.replace(/^https?:\/\//i, "").replace(/\/+$/, "");
    const res = await fetch(`https://${cleanDomain}/api/v1/turn/credentials?apiKey=${encodeURIComponent(METERED_TURN_API_KEY)}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const list = await res.json();
    if (Array.isArray(list) && list.length > 0) {
      dynamicTurnCache = { servers: list, expiresAt: Date.now() + 10 * 60 * 1000 };
      return [...baseServers, ...list];
    }
  } catch (err) {
    console.error("[WebRTC] Dynamic TURN credential fetch failed:", err.message);
  }
  return baseServers;
}

function buildAgoraConfig(channel, uid, ttlSec = AGORA_TOKEN_TTL_SEC) {
  if (!AGORA_VALID) return null;
  const safeTtl = Number.isFinite(Number(ttlSec)) ? Math.max(60, Math.min(86400, Math.floor(Number(ttlSec)))) : 3600;
  const token = RtcTokenBuilder.buildTokenWithUid(
    AGORA_APP_ID,
    AGORA_APP_CERT,
    String(channel),
    Number(uid),
    RtcRole.PUBLISHER,
    safeTtl,
    safeTtl
  );
  if (!token || typeof token !== "string" || !token.startsWith("007")) {
    throw new Error("Agora token generation returned invalid or empty token");
  }
  return { appId: AGORA_APP_ID, channel: String(channel), token, uid: Number(uid), expiresInSec: safeTtl };
}

// Live socket state
const users = new Map(); // socketId -> user object
const activeCalls = new Map(); // callId -> call object
const pendingOtps = new Map(); // phone -> { otp, expiresAt, attempts, lastSentAt }
const otpPhoneRateLimit = new Map(); // phone -> { count, resetAt }
const otpIpRateLimit = new Map(); // ip -> { count, resetAt }
const adminAuthFailures = new Map(); // ip -> { failures, lockUntil }
const adminSessions = new Map(); // tokenHash -> { actor, createdAt, lastSeenAt, expiresAt }
const callerSockets = new Map(); // phone -> socketId (prevents concurrent session double-spend)
const hostSockets = new Map(); // hostCode -> socketId (prevents duplicate host sessions)
const hostAuthFailures = new Map(); // ip -> { failures, lockUntil }
const CALLER_SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const ADMIN_SESSION_IDLE_MS = 2 * 60 * 60 * 1000;
const ADMIN_SESSION_MAX_MS = 4 * 60 * 60 * 1000;
const securityMonitor = createSecurityMonitor({
  pgStore,
  getJsonDb: () => (pgStore ? null : db),
  saveJsonDb: (d) => saveDb(d),
});
function ensurePaymentStores() {
  if (!db.payments || typeof db.payments !== "object") db.payments = {};
  if (!db.paymentIds || typeof db.paymentIds !== "object") db.paymentIds = {};
  if (!db.webhookEvents || typeof db.webhookEvents !== "object") db.webhookEvents = {};
  if (!db.restrictedIds || typeof db.restrictedIds !== "object") db.restrictedIds = {};
  if (!Array.isArray(db.payouts)) db.payouts = [];
  if (!Array.isArray(db.adminAuditLogs)) db.adminAuditLogs = [];
  if (!db.anonSecret || typeof db.anonSecret !== "string" || db.anonSecret.length < 32) {
    db.anonSecret = String(process.env.ANON_TOKEN_SECRET || "").trim() || crypto.randomBytes(32).toString("hex");
  }
}

function appendAdminAuditLog(action, actor, target, details = "") {
  ensurePaymentStores();
  db.adminAuditLogs.unshift({
    id: `adm_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
    action: sanitizeChatText(action, 60),
    actor: sanitizeChatText(actor || "admin_pin_session", 60),
    target: sanitizeChatText(target || "", 120),
    details: sanitizeChatText(details || "", 200),
    createdAt: new Date().toISOString(),
  });
  if (db.adminAuditLogs.length > 200) db.adminAuditLogs.length = 200;
}
const socketRateLimits = new Map(); // `${socketId}:${event}` -> { count, resetAt }
const ipRateLimits = new Map(); // `${ip}:${event}` -> { count, resetAt }
const strangerReportedPairs = new Map(); // `${socketId}:${partnerId}` -> true
const UPI_VPA_REGEX = /^[a-zA-Z0-9._-]{2,64}@[a-zA-Z0-9.-]{2,64}$/;

// Prune expired rate-limit, auth-failure, OTP, and session maps every 5 minutes to prevent memory growth
setInterval(() => {
  const now = Date.now();
  for (const store of [socketRateLimits, ipRateLimits, otpPhoneRateLimit, otpIpRateLimit]) {
    for (const [k, v] of store.entries()) {
      if (!v || v.resetAt <= now) store.delete(k);
    }
  }
  for (const store of [adminAuthFailures, hostAuthFailures]) {
    for (const [k, v] of store.entries()) {
      if (!v || (v.lockUntil > 0 && v.lockUntil <= now)) store.delete(k);
    }
  }
  for (const [k, v] of pendingOtps.entries()) {
    if (!v || v.expiresAt < now) pendingOtps.delete(k);
  }
  for (const [k, s] of adminSessions.entries()) {
    if (!s || s.expiresAt <= now || now - s.lastSeenAt > ADMIN_SESSION_IDLE_MS) adminSessions.delete(k);
  }
  securityMonitor.pruneTrackers();
}, 5 * 60 * 1000).unref();

function getSocketIp(socket) {
  return String(socket?.handshake?.headers?.["x-forwarded-for"] || socket?.handshake?.address || "unknown")
    .split(",")[0]
    .trim();
}

function sanitizeChatText(raw, maxLen = 500) {
  return String(raw || "")
    .replace(/[\u0000-\u001F\u007F\u202A-\u202E\u2066-\u2069]/g, "")
    .trim()
    .slice(0, maxLen);
}

function getAnonSecret() {
  if (process.env.ANON_TOKEN_SECRET) return String(process.env.ANON_TOKEN_SECRET);
  if (pgStore && runtimeAnonSecret) return runtimeAnonSecret;
  ensurePaymentStores();
  return String(db.anonSecret);
}

async function verifyCallerCredentials(phone, rawToken) {
  if (!phone || !rawToken) return null;
  if (pgStore) {
    return pgStore.verifyCallerSession(phone, rawToken);
  }
  const callerRecord = db.callers[phone];
  if (!callerRecord) return null;
  if (callerRecord.sessionTokenUpdatedAt && Date.now() - Number(callerRecord.sessionTokenUpdatedAt) > CALLER_SESSION_TTL_MS) {
    return null;
  }
  const hashMatch = callerRecord.sessionTokenHash
    ? timingSafeEqualStr(sha256Hex(rawToken), callerRecord.sessionTokenHash)
    : false;
  const legacyMatch = callerRecord.sessionToken
    ? timingSafeEqualStr(rawToken, callerRecord.sessionToken)
    : false;
  if (!hashMatch && !legacyMatch) return null;
  return callerRecord;
}

function mintSignedAnonToken() {
  const id = crypto.randomBytes(12).toString("hex");
  const sig = crypto.createHmac("sha256", getAnonSecret()).update(id).digest("hex").slice(0, 32);
  return `${id}.${sig}`;
}

function verifySignedAnonToken(rawToken) {
  const str = String(rawToken || "").trim();
  const dotIdx = str.indexOf(".");
  if (dotIdx <= 0) return null;
  const id = str.slice(0, dotIdx);
  const sig = str.slice(dotIdx + 1);
  if (!/^[a-f0-9]{24}$/i.test(id) || !/^[a-f0-9]{32}$/i.test(sig)) return null;
  const expected = crypto.createHmac("sha256", getAnonSecret()).update(id).digest("hex").slice(0, 32);
  if (!timingSafeEqualStr(sig.toLowerCase(), expected.toLowerCase())) return null;
  return id.toLowerCase();
}

function hashIpForModeration(ip) {
  return crypto.createHmac("sha256", getAnonSecret()).update(`ip:${ip}`).digest("hex").slice(0, 16);
}

const ABUSIVE_WORD_REGEX = /\b(fuck(?:ing|er|ed)?|bitch(?:es)?|asshole|bastard|motherfucker|madarchod|behenchod|bhosdike|chutiya|gandu|randi|slut|whore|rape|kill\s+yourself|nudes?|dick|pussy|boobs|horny|sex\s*chat)\b/i;
const SPAM_LINK_REGEX = /(https?:\/\/\S+|www\.\S+|t\.me\/\S+|wa\.me\/\S+|bit\.ly\/\S+|tinyurl\.com\/\S+|discord\.gg\/\S+|\b[a-z0-9-]{3,}\.(com|in|net|org|xyz|top|live|click|link|me|ly|club|online)\b(\/\S*)?|\b[a-z0-9-]{2,}\.(com|in|net|org|xyz|top|live|click|link|me|ly|club|online)\/\S+)/i;
const PHONE_SHARE_REGEX = /(?:\+?91[\s._-]*)?[6-9](?:[\s._-]*\d){9}\b|(?<!\d)(?:\d[\s._-]*){10,13}(?!\d)/;

function moderateMessageContent(cleanText) {
  if (!cleanText) return { ok: false, code: "empty", warning: "Message cannot be empty." };
  if (ABUSIVE_WORD_REGEX.test(cleanText)) {
    return {
      ok: false,
      code: "abusive_language",
      warning: "Message blocked: Please keep chats respectful and SFW.",
    };
  }
  if (SPAM_LINK_REGEX.test(cleanText)) {
    return {
      ok: false,
      code: "spam_link",
      warning: "Message blocked: External links and promotional URLs are not allowed.",
    };
  }
  const phoneMatch = cleanText.match(PHONE_SHARE_REGEX);
  if (phoneMatch) {
    const digitsOnly = phoneMatch[0].replace(/\D/g, "");
    if (digitsOnly.length >= 10 && digitsOnly.length <= 15) {
      return {
        ok: false,
        code: "phone_number",
        warning: "Message blocked: Sharing phone numbers is disabled for your safety.",
      };
    }
  }
  return { ok: true };
}

function hashHostPin(pin, salt = crypto.randomBytes(16).toString("hex")) {
  const hash = crypto.scryptSync(String(pin), salt, 32).toString("hex");
  return `${salt}:${hash}`;
}

function verifyHostPin(pin, storedHash) {
  if (!storedHash || !String(storedHash).includes(":")) return false;
  const [salt, expectedHex] = String(storedHash).split(":");
  const actualHex = crypto.scryptSync(String(pin || ""), salt, 32).toString("hex");
  return timingSafeEqualStr(actualHex, expectedHex);
}

function atomicDebitCaller(phone, chargeAmount) {
  const callerRecord = phone ? db.callers[phone] : null;
  if (!callerRecord || !Number.isFinite(chargeAmount) || chargeAmount <= 0) {
    return { ok: false, balance: Math.max(0, Number(callerRecord?.balance || 0)) };
  }
  const currentBalance = Number(callerRecord.balance || 0);
  if (currentBalance < chargeAmount || currentBalance <= 0) {
    return { ok: false, balance: Math.max(0, currentBalance) };
  }
  const nextBalance = Math.max(0, Number((currentBalance - chargeAmount).toFixed(2)));
  callerRecord.balance = nextBalance;
  callerRecord.totalSpent = Number(((callerRecord.totalSpent || 0) + chargeAmount).toFixed(2));
  return { ok: true, balance: nextBalance };
}

function atomicCreditCaller(phone, creditAmount) {
  const callerRecord = phone ? db.callers[phone] : null;
  if (!callerRecord || !Number.isFinite(creditAmount) || creditAmount <= 0) {
    return { ok: false, balance: Math.max(0, Number(callerRecord?.balance || 0)) };
  }
  const nextBalance = Math.max(0, Number((Number(callerRecord.balance || 0) + creditAmount).toFixed(2)));
  callerRecord.balance = nextBalance;
  return { ok: true, balance: nextBalance };
}

function isPhoneInActiveCall(phone) {
  for (const call of activeCalls.values()) {
    const cUser = users.get(call.callerId);
    if (cUser && cUser.callerKey === phone) return true;
  }
  return false;
}

function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ""), "utf8");
  const bufB = Buffer.from(String(b || ""), "utf8");
  if (bufA.length === 0 || bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function checkRateLimit(store, key, maxHits, windowMs) {
  const now = Date.now();
  const entry = store.get(key);
  if (!entry || entry.resetAt <= now) {
    store.set(key, { count: 1, resetAt: now + windowMs });
    return { allowed: true, retryAfterSec: 0 };
  }
  if (entry.count >= maxHits) {
    return { allowed: false, retryAfterSec: Math.ceil((entry.resetAt - now) / 1000) };
  }
  entry.count += 1;
  return { allowed: true, retryAfterSec: 0 };
}

function getClientIp(req) {
  return String(req.ip || req.socket?.remoteAddress || "unknown");
}

function normalizePhone(raw) {
  const digits = String(raw || "").replace(/\D/g, "");
  const ten = digits.length === 12 && digits.startsWith("91") ? digits.slice(2) : digits;
  return /^[6-9]\d{9}$/.test(ten) ? ten : "";
}

app.post("/api/auth/send-otp", asyncRoute(async (req, res) => {
  const phone = normalizePhone(req.body.phone);
  if (!phone) {
    return res.status(400).json({ error: "Enter a valid 10-digit Indian mobile number." });
  }

  const clientIp = getClientIp(req);
  const ipLimit = checkRateLimit(otpIpRateLimit, clientIp, 15, 15 * 60 * 1000);
  if (!ipLimit.allowed) {
    securityMonitor.record({
      severity: "MEDIUM",
      category: "otp_rate_limit",
      title: "IP OTP request flood blocked",
      summary: `Blocked OTP requests exceeding 15 per 15m from single IP`,
      affectedSystem: "auth_otp",
      actionTaken: "Blocked with HTTP 429",
      ipHash: hashIpForModeration(clientIp),
    });
    return res.status(429).json({
      error: `Too many OTP requests from this network. Try again in ${ipLimit.retryAfterSec}s.`,
    });
  }

  if (pgStore) {
    const existingPg = await pgStore.getOtpChallenge(phone);
    const lastSentMs = existingPg?.last_sent_at ? new Date(existingPg.last_sent_at).getTime() : 0;
    if (lastSentMs && Date.now() - lastSentMs < OTP_COOLDOWN_MS) {
      const waitSec = Math.ceil((OTP_COOLDOWN_MS - (Date.now() - lastSentMs)) / 1000);
      return res.status(429).json({
        error: `Please wait ${waitSec}s before requesting another OTP.`,
      });
    }
  } else {
    const existing = pendingOtps.get(phone);
    if (existing && Date.now() - existing.lastSentAt < OTP_COOLDOWN_MS) {
      const waitSec = Math.ceil((OTP_COOLDOWN_MS - (Date.now() - existing.lastSentAt)) / 1000);
      return res.status(429).json({
        error: `Please wait ${waitSec}s before requesting another OTP.`,
      });
    }
  }

  const phoneLimit = checkRateLimit(otpPhoneRateLimit, phone, 5, 15 * 60 * 1000);
  if (!phoneLimit.allowed) {
    securityMonitor.record({
      severity: "MEDIUM",
      category: "otp_rate_limit",
      title: "Phone OTP request limit exceeded",
      summary: `OTP flood blocked for ******${phone.slice(-4)}`,
      affectedSystem: "auth_otp",
      accountAffected: true,
      actionTaken: "Blocked with HTTP 429",
      ipHash: hashIpForModeration(clientIp),
      targetRef: `caller:******${phone.slice(-4)}`,
    });
    return res.status(429).json({
      error: `OTP request limit reached for this number. Try again in ${phoneLimit.retryAfterSec}s.`,
    });
  }

  const otp = String(crypto.randomInt(100000, 1000000));
  if (pgStore) {
    await pgStore.upsertOtpChallenge({
      phone,
      otp,
      expiresAtIso: new Date(Date.now() + OTP_TTL_MS).toISOString(),
      lastSentAtIso: new Date().toISOString(),
    });
  } else {
    pendingOtps.set(phone, {
      otp,
      expiresAt: Date.now() + OTP_TTL_MS,
      attempts: 0,
      lastSentAt: Date.now(),
    });
  }

  // Real SMS via Fast2SMS TRAI DLT route (all 3 validated env vars required)
  const fast2Sms = resolveFast2SmsDltConfig();
  if (fast2Sms.configured) {
    try {
      const smsRes = await fetch(FAST2SMS_API_URL, {
        method: "POST",
        headers: {
          authorization: fast2Sms.apiKey,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          route: "dlt",
          sender_id: fast2Sms.senderId,
          message: fast2Sms.messageId,
          variables_values: otp,
          numbers: phone,
        }),
        signal: AbortSignal.timeout(FAST2SMS_TIMEOUT_MS),
      });
      const smsJson = await smsRes.json().catch(() => null);
      if (!smsRes.ok || !smsJson || smsJson.return !== true) {
        throw new Error(`Fast2SMS DLT delivery error (HTTP ${smsRes.status}, return=${smsJson?.return})`);
      }
      return res.json({ ok: true, mode: "sms" });
    } catch (err) {
      console.error("SMS send failed:", err.message);
      securityMonitor.record({
        severity: "HIGH",
        category: "fast2sms_delivery_error",
        title: "Fast2SMS DLT OTP delivery failed",
        summary: err.message,
        affectedSystem: "auth_otp",
        actionTaken: IS_PRODUCTION ? "Cleared OTP challenge and returned 503" : "Logged warning",
        ipHash: hashIpForModeration(clientIp),
        targetRef: `caller:******${phone.slice(-4)}`,
      });
      if (IS_PRODUCTION) {
        if (pgStore) await pgStore.deleteOtpChallenge(phone);
        else pendingOtps.delete(phone);
        return res.status(503).json({ error: "SMS OTP delivery failed. Please try again shortly." });
      }
    }
  } else if (fast2Sms.partialOrInvalid) {
    securityMonitor.record({
      severity: "HIGH",
      category: "fast2sms_config_invalid",
      title: "Fast2SMS DLT configuration incomplete or invalid",
      summary: `Blocked SMS OTP send (${fast2Sms.reason})`,
      affectedSystem: "auth_otp",
      actionTaken: IS_PRODUCTION ? "Cleared OTP challenge and returned 503" : "Logged warning",
      ipHash: hashIpForModeration(clientIp),
      targetRef: `caller:******${phone.slice(-4)}`,
    });
  }

  const isIsolatedSyntheticOtp =
    String(process.env.STAGING_ISOLATION_MODE || "").trim().toLowerCase() === "true" &&
    phone === "9000011111" &&
    !fast2Sms.configured;
  if (isIsolatedSyntheticOtp) {
    return res.json({ ok: true, mode: "staging_synthetic", demoOtp: otp });
  }

  if (IS_PRODUCTION) {
    if (pgStore) await pgStore.deleteOtpChallenge(phone);
    else pendingOtps.delete(phone);
    return res.status(503).json({ error: "SMS OTP service is not configured." });
  }

  return res.json({ ok: true, mode: "demo", demoOtp: otp });
}));

app.post("/api/auth/verify-otp", asyncRoute(async (req, res) => {
  const clientIp = getClientIp(req);
  const ipVerifyLimit = checkRateLimit(ipRateLimits, `${clientIp}:verify_otp`, 25, 15 * 60 * 1000);
  if (!ipVerifyLimit.allowed) {
    return res.status(429).json({ error: "Too many verification attempts. Please wait." });
  }
  const phone = normalizePhone(req.body.phone);
  const otp = String(req.body.otp || "").trim();
  const displayName = String(req.body.name || "").trim().slice(0, 24);
  const dpdpConsent = req.body.dpdpConsent === true;
  if (!dpdpConsent) {
    return res.status(400).json({ error: "Affirmative 18+ and DPDP Privacy Policy consent is required." });
  }
  const consentVersion = String(req.body.consentVersion || "2026-12-23").trim().slice(0, 32) || "2026-12-23";
  const consentAcceptedAt = new Date().toISOString();
  const consentIpHash = hashIpForModeration(clientIp);
  const token = crypto.randomBytes(24).toString("hex");

  if (pgStore) {
    const rec = phone ? await pgStore.getOtpChallenge(phone) : null;
    const expMs = rec?.expires_at ? new Date(rec.expires_at).getTime() : 0;
    if (!phone || !rec || expMs < Date.now()) {
      if (phone && rec && expMs < Date.now()) await pgStore.deleteOtpChallenge(phone);
      return res.status(400).json({ error: "Invalid or expired OTP. Please request a new one." });
    }
    if (Number(rec.attempts || 0) >= OTP_MAX_VERIFY_ATTEMPTS) {
      await pgStore.deleteOtpChallenge(phone);
      return res.status(429).json({ error: "Too many failed OTP attempts. Request a new OTP." });
    }
    if (!timingSafeEqualStr(sha256Hex(otp), rec.otp_hash)) {
      const nextAttempts = await pgStore.incrementOtpAttempt(phone);
      if (nextAttempts >= OTP_MAX_VERIFY_ATTEMPTS) {
        await pgStore.deleteOtpChallenge(phone);
        securityMonitor.record({
          severity: "HIGH",
          category: "otp_bruteforce_lockout",
          title: "OTP brute-force lockout triggered",
          summary: `5 invalid OTP attempts cleared challenge for ******${phone.slice(-4)}`,
          affectedSystem: "auth_otp",
          accountAffected: true,
          actionTaken: "Challenge invalidated, HTTP 429 returned",
          ipHash: hashIpForModeration(clientIp),
          targetRef: `caller:******${phone.slice(-4)}`,
        });
        return res.status(429).json({ error: "Too many failed OTP attempts. Request a new OTP." });
      }
      const remaining = OTP_MAX_VERIFY_ATTEMPTS - nextAttempts;
      return res.status(400).json({
        error: `Invalid OTP. ${remaining} attempt${remaining === 1 ? "" : "s"} remaining.`,
      });
    }
    await pgStore.deleteOtpChallenge(phone);
    const pgUser = await pgStore.upsertCallerLogin({
      phone,
      displayName,
      sessionToken: token,
      signupBonus: SIGNUP_BONUS_INR,
      consentVersion,
      consentAcceptedAt,
      consentIpHash,
    });
    return res.json({
      ok: true,
      phone,
      sessionToken: token,
      name: pgUser.name,
      balance: pgUser.balance,
    });
  }

  const record = phone ? pendingOtps.get(phone) : null;
  if (!phone || !record || record.expiresAt < Date.now()) {
    if (phone && record && record.expiresAt < Date.now()) pendingOtps.delete(phone);
    return res.status(400).json({ error: "Invalid or expired OTP. Please request a new one." });
  }

  if (record.attempts >= OTP_MAX_VERIFY_ATTEMPTS) {
    pendingOtps.delete(phone);
    return res.status(429).json({ error: "Too many failed OTP attempts. Request a new OTP." });
  }

  if (!timingSafeEqualStr(record.otp, otp)) {
    record.attempts += 1;
    if (record.attempts >= OTP_MAX_VERIFY_ATTEMPTS) {
      pendingOtps.delete(phone);
      securityMonitor.record({
        severity: "HIGH",
        category: "otp_bruteforce_lockout",
        title: "OTP brute-force lockout triggered",
        summary: `5 invalid OTP attempts cleared challenge for ******${phone.slice(-4)}`,
        affectedSystem: "auth_otp",
        accountAffected: true,
        actionTaken: "Challenge invalidated, HTTP 429 returned",
        ipHash: hashIpForModeration(clientIp),
        targetRef: `caller:******${phone.slice(-4)}`,
      });
      return res.status(429).json({ error: "Too many failed OTP attempts. Request a new OTP." });
    }
    const remaining = OTP_MAX_VERIFY_ATTEMPTS - record.attempts;
    return res.status(400).json({
      error: `Invalid OTP. ${remaining} attempt${remaining === 1 ? "" : "s"} remaining.`,
    });
  }
  pendingOtps.delete(phone);

  const tokenHash = sha256Hex(token);
  if (!db.callers[phone]) {
    db.callers[phone] = {
      phone,
      name: displayName || `User${phone.slice(-4)}`,
      balance: SIGNUP_BONUS_INR,
      totalSpent: 0,
      sessionTokenHash: tokenHash,
      sessionTokenUpdatedAt: Date.now(),
      consentVersion,
      consentAcceptedAt,
      consentIpHash,
    };
  } else {
    if (displayName) db.callers[phone].name = displayName;
    db.callers[phone].sessionTokenHash = tokenHash;
    db.callers[phone].sessionTokenUpdatedAt = Date.now();
    db.callers[phone].consentVersion = consentVersion;
    db.callers[phone].consentAcceptedAt = consentAcceptedAt;
    db.callers[phone].consentIpHash = consentIpHash;
    delete db.callers[phone].sessionToken;
  }
  saveDb(db);

  return res.json({
    ok: true,
    phone,
    sessionToken: token,
    name: db.callers[phone].name,
    balance: db.callers[phone].balance,
  });
}));

app.post("/api/auth/logout", asyncRoute(async (req, res) => {
  const phone = normalizePhone(req.body?.phone || req.headers["x-caller-phone"]);
  const sessionToken = String(req.body?.sessionToken || req.headers["x-session-token"] || "");
  const caller = await verifyCallerCredentials(phone, sessionToken);
  if (!caller) return res.status(401).json({ error: "Session invalid or already signed out." });
  if (pgStore) {
    await pgStore.revokeCallerSession(phone);
  } else if (db.callers[phone]) {
    delete db.callers[phone].sessionTokenHash;
    delete db.callers[phone].sessionToken;
    delete db.callers[phone].sessionTokenUpdatedAt;
    saveDb(db);
  }
  const liveSockId = callerSockets.get(phone);
  if (liveSockId) {
    const liveSock = io.sockets.sockets.get(liveSockId);
    const liveUser = users.get(liveSockId);
    if (liveUser?.currentCallId) endCall(liveUser.currentCallId, "ended_by_user");
    if (liveSock) {
      liveSock.emit("session:replaced", { message: "Signed out successfully." });
      users.delete(liveSockId);
      liveSock.disconnect(true);
    }
    callerSockets.delete(phone);
  }
  return res.json({ ok: true });
}));

function readCallerAuthHeaders(req) {
  const phone = normalizePhone(req.headers["x-caller-phone"] || req.body?.phone);
  const sessionToken = String(req.headers["x-session-token"] || req.body?.sessionToken || "");
  return { phone, sessionToken };
}

app.get("/api/caller/my-data", asyncRoute(async (req, res) => {
  const { phone, sessionToken } = readCallerAuthHeaders(req);
  const caller = await verifyCallerCredentials(phone, sessionToken);
  if (!caller) return res.status(401).json({ error: "Unauthorized. Please sign in again." });
  if (pgStore) {
    const data = await pgStore.getCallerMyData(phone);
    if (!data) return res.status(404).json({ error: "Account not found." });
    return res.json(data);
  }
  ensurePaymentStores();
  const c = db.callers[phone];
  const calls = (db.calls || [])
    .filter((x) => x.callerPhone === phone)
    .slice(0, 50)
    .map((x) => ({
      id: x.id,
      hostName: x.hostName,
      ratePerMin: Number(x.ratePerMin || 0),
      status: x.status,
      durationSec: Number(x.durationSec || 0),
      totalCharged: Number(x.totalCharged || 0),
      startedAt: x.startedAt,
      endedAt: x.endedAt,
    }));
  const payments = Object.values(db.payments || {})
    .filter((p) => p.phone === phone)
    .slice(0, 50)
    .map((p) => ({
      orderId: p.orderId,
      paymentId: p.paymentId || "",
      amountInr: Number(p.amount || 0),
      currency: p.currency || "INR",
      status: p.credited ? "captured" : "created",
      createdAt: p.createdAt,
      creditedAt: p.creditedAt,
    }));
  return res.json({
    profile: {
      phoneMasked: `******${phone.slice(-4)}`,
      displayName: c.name,
      gender: c.gender || "Any",
      language: c.language || "Malayalam / English",
      consentVersion: c.consentVersion || null,
      consentAcceptedAt: c.consentAcceptedAt || null,
      createdAt: null,
    },
    wallet: {
      balance: Number(Number(c.balance || 0).toFixed(2)),
      totalCredited: payments.filter((p) => p.status === "captured").reduce((s, p) => s + p.amountInr, 0),
      totalSpent: Number(Number(c.totalSpent || 0).toFixed(2)),
    },
    calls,
    payments,
    transactions: [],
  });
}));

app.post("/api/caller/update-profile", asyncRoute(async (req, res) => {
  const { phone, sessionToken } = readCallerAuthHeaders(req);
  const caller = await verifyCallerCredentials(phone, sessionToken);
  if (!caller) return res.status(401).json({ error: "Unauthorized." });
  const displayName = sanitizeChatText(req.body?.displayName || "", 24);
  if (!displayName) return res.status(400).json({ error: "Display name is required (max 24 chars)." });
  const validGenders = new Set(["Any", "Male", "Female", "Other"]);
  const gender = validGenders.has(req.body?.gender) ? req.body.gender : (caller.gender || "Any");
  const language = sanitizeChatText(req.body?.language || caller.language || "Malayalam / English", 30) || "Malayalam / English";
  if (pgStore) {
    await pgStore.updateCallerProfile({ phone, displayName, gender, language });
  } else if (db.callers[phone]) {
    db.callers[phone].name = displayName;
    db.callers[phone].gender = gender;
    db.callers[phone].language = language;
    saveDb(db);
  }
  const liveSockId = callerSockets.get(phone);
  const liveUser = liveSockId ? users.get(liveSockId) : null;
  if (liveUser) {
    liveUser.name = displayName;
    liveUser.gender = gender;
    liveUser.language = language;
  }
  return res.json({ ok: true, displayName, gender, language });
}));

app.post("/api/caller/delete-account", asyncRoute(async (req, res) => {
  const { phone, sessionToken } = readCallerAuthHeaders(req);
  const caller = await verifyCallerCredentials(phone, sessionToken);
  if (!caller) return res.status(401).json({ error: "Unauthorized." });
  if (isPhoneInActiveCall(phone)) {
    return res.status(409).json({ error: "End your active call before deleting your account." });
  }
  if (pgStore) {
    const delRes = await pgStore.anonymizeCallerAccount(phone);
    if (!delRes.ok) return res.status(409).json({ error: delRes.error || "Unable to delete account." });
  } else if (db.callers[phone]) {
    const anonKey = `del_${sha256Hex(phone).slice(0, 14)}_${Date.now().toString(36)}`;
    const old = db.callers[phone];
    db.callers[anonKey] = { phone: anonKey, name: "Deleted User", balance: old.balance || 0, totalSpent: old.totalSpent || 0 };
    delete db.callers[phone];
    saveDb(db);
  }
  const liveSockId = callerSockets.get(phone);
  if (liveSockId) {
    const liveSock = io.sockets.sockets.get(liveSockId);
    if (liveSock) {
      liveSock.emit("session:replaced", { message: "Your account data has been anonymized & deleted." });
      users.delete(liveSockId);
      liveSock.disconnect(true);
    }
    callerSockets.delete(phone);
  }
  securityMonitor.record({
    severity: "MEDIUM",
    category: "data_principal_erasure",
    title: "Caller DPDP account erasure completed",
    summary: `Personal identifiers anonymized for ******${phone.slice(-4)}`,
    affectedSystem: "dpdp_privacy",
    accountAffected: true,
    actionTaken: "Session revoked and PII anonymized (immutable ledger preserved)",
    ipHash: hashIpForModeration(getClientIp(req)),
    targetRef: `caller:******${phone.slice(-4)}`,
  });
  return res.json({ ok: true });
}));

function isRazorpayEnabled() {
  return Boolean(RAZORPAY_KEY_ID && RAZORPAY_KEY_SECRET);
}

app.get("/api/payments/config", (req, res) => {
  res.json({
    enabled: isRazorpayEnabled(),
    keyId: isRazorpayEnabled() ? RAZORPAY_KEY_ID : null,
  });
});

app.post("/api/payments/create-order", asyncRoute(async (req, res) => {
  if (!isRazorpayEnabled()) {
    return res.status(400).json({ error: "Razorpay keys not configured.", mode: "demo" });
  }
  const phone = normalizePhone(req.body.phone);
  const sessionToken = String(req.body.sessionToken || "");
  const amount = Number(req.body.amount);
  const callerRecord = await verifyCallerCredentials(phone, sessionToken);
  if (!callerRecord) {
    return res.status(401).json({ error: "Session expired. Please sign in again." });
  }
  const orderRate = checkRateLimit(ipRateLimits, `ord:${phone}`, 10, 10 * 60 * 1000);
  if (!orderRate.allowed) {
    return res.status(429).json({ error: "Too many payment order requests. Please wait a few minutes." });
  }
  if (!ALLOWED_TOPUP_PACKS.has(amount)) {
    return res.status(400).json({ error: "Invalid coin pack amount." });
  }

  try {
    const authHeader = Buffer.from(`${RAZORPAY_KEY_ID}:${RAZORPAY_KEY_SECRET}`).toString("base64");
    const rzpRes = await fetch(`${RAZORPAY_API_BASE}/v1/orders`, {
      method: "POST",
      headers: {
        Authorization: `Basic ${authHeader}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        amount: amount * 100,
        currency: "INR",
        receipt: `kc_${phone.slice(-4)}_${Date.now()}`,
        notes: { phone, packAmount: String(amount) },
      }),
      signal: AbortSignal.timeout(8000),
    });
    const order = await rzpRes.json();
    if (!rzpRes.ok || !order.id) {
      return res.status(502).json({ error: order?.error?.description || "Failed to create Razorpay order." });
    }
    if (pgStore) {
      await pgStore.createPaymentOrder({ phone, orderId: order.id, amountInr: amount });
    } else {
      ensurePaymentStores();
      db.payments[order.id] = {
        orderId: order.id,
        phone,
        amount,
        currency: "INR",
        credited: false,
        paymentId: null,
        createdAt: new Date().toISOString(),
      };
      saveDb(db);
    }
    return res.json({
      orderId: order.id,
      amount: order.amount,
      currency: order.currency,
      keyId: RAZORPAY_KEY_ID,
    });
  } catch (err) {
    return res.status(502).json({ error: "Payment gateway unreachable. Try again." });
  }
}));

function creditVerifiedRazorpayOrder(order, orderId, paymentId) {
  ensurePaymentStores();
  if (order.credited) {
    if (order.paymentId && order.paymentId !== paymentId) {
      return { ok: false, status: 409, error: "Order already captured with a different payment ID." };
    }
    const bal = Number(db.callers[order.phone]?.balance || 0);
    return { ok: true, alreadyCredited: true, balance: bal };
  }

  const existingOrderForPay = db.paymentIds[paymentId];
  if (existingOrderForPay && existingOrderForPay !== orderId) {
    return { ok: false, status: 409, error: "Payment ID already used for another order." };
  }

  const creditRes = atomicCreditCaller(order.phone, order.amount);
  if (!creditRes.ok) {
    return { ok: false, status: 400, error: "Caller wallet not found." };
  }

  order.credited = true;
  order.paymentId = paymentId;
  order.creditedAt = new Date().toISOString();
  db.payments[orderId] = order;
  db.paymentIds[paymentId] = orderId;
  saveDb(db);

  for (const user of users.values()) {
    if (user.role === "caller" && user.callerKey === order.phone) {
      user.balance = creditRes.balance;
      io.to(user.id).emit("wallet:updated", { balance: user.balance });
    }
  }
  return { ok: true, alreadyCredited: false, balance: creditRes.balance };
}

async function fetchRazorpayPayment(paymentId) {
  const authHeader = Buffer.from(`${RAZORPAY_KEY_ID}:${RAZORPAY_KEY_SECRET}`).toString("base64");
  const res = await fetch(`${RAZORPAY_API_BASE}/v1/payments/${encodeURIComponent(paymentId)}`, {
    headers: { Authorization: `Basic ${authHeader}` },
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) {
    throw new Error(`Razorpay API HTTP ${res.status}`);
  }
  return res.json();
}

app.post("/api/payments/verify", asyncRoute(async (req, res) => {
  if (!isRazorpayEnabled()) {
    return res.status(400).json({ error: "Razorpay keys not configured." });
  }
  const phone = normalizePhone(req.body.phone);
  const sessionToken = String(req.body.sessionToken || "");
  const callerRecord = await verifyCallerCredentials(phone, sessionToken);
  if (!callerRecord) {
    return res.status(401).json({ error: "Session expired." });
  }
  const verifyRate = checkRateLimit(ipRateLimits, `payv:${phone}`, 20, 10 * 60 * 1000);
  if (!verifyRate.allowed) {
    return res.status(429).json({ error: "Too many payment verification attempts." });
  }

  const orderId = String(req.body.razorpay_order_id || "").trim();
  const paymentId = String(req.body.razorpay_payment_id || "").trim();
  const signature = String(req.body.razorpay_signature || "").trim();
  let order;
  if (pgStore) {
    order = await pgStore.getPaymentOrder(orderId);
  } else {
    ensurePaymentStores();
    order = db.payments[orderId];
  }
  if (!order || order.phone !== phone || !paymentId || !signature) {
    return res.status(400).json({ error: "Invalid payment verification payload." });
  }

  const expectedSig = crypto
    .createHmac("sha256", RAZORPAY_KEY_SECRET)
    .update(`${orderId}|${paymentId}`)
    .digest("hex");

  if (!timingSafeEqualStr(signature, expectedSig)) {
    securityMonitor.record({
      severity: "CRITICAL",
      category: "razorpay_signature_tamper",
      title: "Invalid Razorpay checkout signature blocked",
      summary: `Signature verification failed for order ${orderId}`,
      affectedSystem: "payments_checkout",
      accountAffected: true,
      financialAffected: false,
      actionTaken: "Rejected with HTTP 400 (no wallet credit)",
      ipHash: hashIpForModeration(getClientIp(req)),
      targetRef: orderId,
    });
    return res.status(400).json({ error: "Payment signature verification failed." });
  }

  // Server-to-server verification against Razorpay API (never trust client amount/status/order)
  let rzpPay;
  try {
    rzpPay = await fetchRazorpayPayment(paymentId);
  } catch {
    return res.status(502).json({ error: "Could not verify payment with Razorpay API." });
  }

  if (
    !rzpPay ||
    rzpPay.id !== paymentId ||
    rzpPay.order_id !== orderId ||
    String(rzpPay.status || "").toLowerCase() !== "captured" ||
    String(rzpPay.currency || "").toUpperCase() !== "INR" ||
    Number(rzpPay.amount) !== order.amount * 100
  ) {
    securityMonitor.record({
      severity: "HIGH",
      category: "razorpay_api_mismatch",
      title: "Razorpay API attributes mismatch rejected",
      summary: `Order ${orderId} status=${rzpPay?.status} amount=${rzpPay?.amount} expected=${order.amount * 100}`,
      affectedSystem: "payments_checkout",
      accountAffected: true,
      financialAffected: false,
      actionTaken: "Rejected with HTTP 400 (no wallet credit)",
      ipHash: hashIpForModeration(getClientIp(req)),
      targetRef: orderId,
    });
    return res.status(400).json({ error: "Razorpay payment attributes failed server verification." });
  }

  if (pgStore) {
    const pgRes = await pgStore.creditVerifiedPayment({
      orderId,
      paymentId: rzpPay.id,
      verifiedOrderId: rzpPay.order_id,
      paidAmountPaise: Number(rzpPay.amount),
      paidCurrency: rzpPay.currency,
      paymentStatus: rzpPay.status,
      signatureVerified: true,
      source: "checkout",
      rawPayload: rzpPay,
    });
    if (!pgRes.ok) {
      const status = /conflict|already/i.test(pgRes.error || "") ? 409 : 400;
      return res.status(status).json({ error: pgRes.error || "Payment verification failed." });
    }
    for (const user of users.values()) {
      if (user.role === "caller" && user.callerKey === phone) {
        user.balance = pgRes.balance;
        if (!pgRes.alreadyCredited) io.to(user.id).emit("wallet:updated", { balance: user.balance });
      }
    }
    return res.json({ ok: true, balance: pgRes.balance, alreadyCredited: pgRes.alreadyCredited });
  }

  const result = creditVerifiedRazorpayOrder(order, orderId, paymentId);
  if (!result.ok) {
    return res.status(result.status || 400).json({ error: result.error });
  }

  return res.json({ ok: true, balance: result.balance, alreadyCredited: result.alreadyCredited });
}));

async function handleRazorpayWebhook(req, res) {
  if (!isRazorpayEnabled() || !RAZORPAY_WEBHOOK_SECRET) {
    return res.status(503).json({ error: "Razorpay webhook secret not configured." });
  }

  const signature = String(req.headers["x-razorpay-signature"] || "").trim();
  const eventId = String(req.headers["x-razorpay-event-id"] || "").trim();
  if (!signature || !eventId || !Buffer.isBuffer(req.body)) {
    return res.status(400).json({ error: "Invalid webhook headers or body." });
  }

  const expectedSig = crypto
    .createHmac("sha256", RAZORPAY_WEBHOOK_SECRET)
    .update(req.body)
    .digest("hex");

  if (!timingSafeEqualStr(signature, expectedSig)) {
    securityMonitor.record({
      severity: "CRITICAL",
      category: "webhook_invalid_signature",
      title: "Forged or invalid Razorpay webhook signature rejected",
      summary: `Rejected webhook event=${eventId} with invalid HMAC signature`,
      affectedSystem: "payments_webhook",
      financialAffected: false,
      actionTaken: "Rejected with HTTP 401",
      ipHash: hashIpForModeration(getClientIp(req)),
      targetRef: eventId,
    });
    return res.status(401).json({ error: "Invalid webhook signature." });
  }

  let payload;
  try {
    payload = JSON.parse(req.body.toString("utf8"));
  } catch {
    return res.status(400).json({ error: "Malformed JSON webhook body." });
  }

  const eventType = String(payload?.event || "");
  if (eventType !== "payment.captured" && eventType !== "order.paid") {
    return res.json({ ok: true, ignored: true });
  }

  const entity = payload?.payload?.payment?.entity;
  const paymentId = String(entity?.id || "").trim();
  const orderId = String(entity?.order_id || "").trim();
  const status = String(entity?.status || "").toLowerCase();
  const currency = String(entity?.currency || "").toUpperCase();
  const amountPaise = Number(entity?.amount);

  if (!paymentId || !orderId || status !== "captured" || currency !== "INR" || !Number.isFinite(amountPaise)) {
    return res.status(400).json({ error: "Invalid captured payment payload." });
  }

  if (pgStore) {
    const order = await pgStore.getPaymentOrder(orderId);
    if (!order || amountPaise !== order.amount * 100) {
      return res.status(404).json({ error: "Order not found or amount mismatch." });
    }
    const pgRes = await pgStore.creditVerifiedPayment({
      orderId,
      paymentId,
      verifiedOrderId: orderId,
      paidAmountPaise: amountPaise,
      paidCurrency: currency,
      paymentStatus: status,
      signatureVerified: true,
      source: "webhook",
      webhookEventId: eventId,
      webhookEventType: eventType,
      rawPayload: payload,
    });
    if (!pgRes.ok) {
      const httpCode = /already|conflict|associated/i.test(pgRes.error || "") ? 409 : 400;
      return res.status(httpCode).json({ error: pgRes.error || "Webhook verification failed." });
    }
    for (const user of users.values()) {
      if (user.role === "caller" && user.callerKey === order.phone) {
        user.balance = pgRes.balance;
        if (!pgRes.alreadyCredited) io.to(user.id).emit("wallet:updated", { balance: user.balance });
      }
    }
    return res.json({ ok: true, alreadyCredited: pgRes.alreadyCredited, balance: pgRes.balance });
  }

  ensurePaymentStores();
  const prevEvt = db.webhookEvents[eventId];
  if (prevEvt) {
    if (prevEvt.orderId !== orderId || prevEvt.paymentId !== paymentId) {
      return res.status(409).json({ error: "Webhook event ID already bound to a different payment." });
    }
    const bal = Number(db.callers[db.payments[orderId]?.phone]?.balance || 0);
    return res.json({ ok: true, alreadyCredited: true, balance: bal });
  }

  const order = db.payments[orderId];
  if (!order || amountPaise !== order.amount * 100) {
    return res.status(404).json({ error: "Order not found or amount mismatch." });
  }

  const result = creditVerifiedRazorpayOrder(order, orderId, paymentId);
  if (!result.ok) {
    return res.status(result.status || 400).json({ error: result.error });
  }

  db.webhookEvents[eventId] = { orderId, paymentId, processedAt: new Date().toISOString() };
  saveDb(db);
  return res.json({ ok: true, alreadyCredited: result.alreadyCredited, balance: result.balance });
}

// Anonymous Stranger-to-Stranger Text Chat Queue + Transparent Free AI Buddy Fallback
let strangerQueue = []; // array of socketIds waiting
const strangerPairs = new Map(); // socketId -> partnerSocketId (or "AI_BUDDY")

function getAiBuddyReply(userText) {
  const t = String(userText || "").toLowerCase();
  if (/(hi|hello|hey|hai|helo|halo|namaskaram|sugam)/.test(t)) {
    const greetings = [
      "Hey! Sugamalle? 😊 I'm Kochi AI Buddy (a friendly bot here while real hosts come online). How's your day going?",
      "Hai! Welcome to KochiConnect ♥ Sugamano? Tell me, what's on your mind today?",
      "Hello from Kochi! ✨ I'm your AI Buddy bot—ready to chat in Malayalam or English. Enthella vishesham?",
    ];
    return greetings[Math.floor(Math.random() * greetings.length)];
  }
  if (/(alone|lonely|bored|sad|stress|tired|sleep|night)/.test(t)) {
    return "Totally get that feeling... late nights can feel quiet sometimes. Want to vent, talk about movies, or just chill? I'm listening! 🌙";
  }
  if (/(kochi|kerala|marine|fort|infopark|kakkanad|ernakulam|chai|chaya)/.test(t)) {
    return "Nothing beats an evening breeze at Marine Drive or a hot chaya in Fort Kochi! ☕ Which part of Kochi are you from?";
  }
  if (/(girl|boy|male|female|age|name|who are you|bot|real)/.test(t)) {
    return "I'm Kochi AI Buddy — an automated AI bot here 24/7 so you never feel alone when human hosts are busy! You can also join a live call with verified human hosts anytime. ♥";
  }
  if (/(music|song|movie|film|mollywood)/.test(t)) {
    return "Malayalam indie songs & classic Mollywood movies are the best vibe! 🎵 Have you tried the Vibe Music player at the top of KochiConnect?";
  }
  if (/(bye|gn|good night|see you|pokunnu)/.test(t)) {
    return "Good night & take care! Come back to KochiConnect anytime you want someone to talk to ♥";
  }
  const fallbacks = [
    "Haha nice! Tell me more—entha paripadi today? 😊",
    "I hear you! Sometimes just typing it out makes things lighter. What else is going on?",
    "That sounds interesting! Are you a night owl or usually up early in Kochi? 🌙",
    "Poli! 😄 By the way, if you want a live voice call with a real verified host, tap 'Join KochiConnect' anytime.",
    "True that! What kind of music or movies do you enjoy when chilling?",
  ];
  return fallbacks[Math.floor(Math.random() * fallbacks.length)];
}

function leaveStrangerChat(socketId, notifyPartner = true) {
  strangerQueue = strangerQueue.filter((id) => id !== socketId);
  const partnerId = strangerPairs.get(socketId);
  if (partnerId) {
    strangerPairs.delete(socketId);
    strangerReportedPairs.delete(`${socketId}:${partnerId}`);
    if (partnerId !== "AI_BUDDY") {
      strangerPairs.delete(partnerId);
      strangerReportedPairs.delete(`${partnerId}:${socketId}`);
      if (notifyPartner) {
        io.to(partnerId).emit("stranger:left");
      }
    }
  }
}

function getStrangerKeys(socket) {
  const user = socket ? users.get(socket.id) : null;
  const stableAccount = getStableUserId(user);
  const verifiedAnonId = verifySignedAnonToken(socket?.data?.strangerToken || socket?.handshake?.auth?.strangerToken);
  const cleanToken = verifiedAnonId ? `stranger:${verifiedAnonId}` : "";
  const allIds = [stableAccount, cleanToken].filter(Boolean);
  if (allIds.length === 0 && socket?.id) {
    allIds.push(`stranger_sock:${socket.id}`);
  }
  const clientIp = getSocketIp(socket);
  const ipKey = clientIp && clientIp !== "unknown" ? `ip:${hashIpForModeration(clientIp)}` : "";
  return { primaryId: stableAccount || cleanToken || `stranger_sock:${socket?.id || ""}`, allIds, ipKey };
}

async function isStrangerBlocked(sockA, sockB) {
  if (!sockA || !sockB) return true;
  const keysA = getStrangerKeys(sockA);
  const keysB = getStrangerKeys(sockB);
  // Prevent same logged-in user or same browser strangerClientId from matching itself across tabs
  if (keysA.allIds.some((id) => !id.startsWith("stranger_sock:") && keysB.allIds.includes(id))) {
    return true;
  }
  if (pgStore) {
    return pgStore.isBlockedPair(keysA.allIds, keysB.allIds);
  }
  if (!db.blocks || typeof db.blocks !== "object") return false;
  for (const idA of keysA.allIds) {
    const listA = db.blocks[idA];
    if (Array.isArray(listA) && keysB.allIds.some((idB) => listA.includes(idB))) return true;
  }
  for (const idB of keysB.allIds) {
    const listB = db.blocks[idB];
    if (Array.isArray(listB) && keysA.allIds.some((idA) => listB.includes(idA))) return true;
  }
  return false;
}

async function addStrangerBlock(sockA, sockB) {
  const keysA = getStrangerKeys(sockA);
  const keysB = getStrangerKeys(sockB);
  const persistentA = keysA.allIds.filter((id) => !id.startsWith("stranger_sock:"));
  const persistentB = keysB.allIds.filter((id) => !id.startsWith("stranger_sock:"));
  const srcList = persistentA.length ? persistentA : [keysA.primaryId];
  const dstList = persistentB.length ? persistentB : [keysB.primaryId];
  if (pgStore) {
    const pairs = [];
    for (const a of srcList) {
      for (const b of dstList) {
        if (a !== b) pairs.push([a, b]);
      }
    }
    await pgStore.addBlocksBatch(pairs);
    return;
  }
  if (!db.blocks || typeof db.blocks !== "object") db.blocks = {};
  for (const a of srcList) {
    if (!Array.isArray(db.blocks[a])) db.blocks[a] = [];
    for (const b of dstList) {
      if (a !== b && !db.blocks[a].includes(b)) db.blocks[a].push(b);
    }
  }
}

async function isSafetyRestricted(socket) {
  const { allIds, ipKey } = getStrangerKeys(socket);
  const checkIds = ipKey ? [...allIds, ipKey] : allIds;
  if (pgStore) {
    return pgStore.findActiveRestriction(checkIds);
  }
  if (!db.restrictedIds || typeof db.restrictedIds !== "object") return null;
  const now = Date.now();
  for (const id of checkIds) {
    const rec = db.restrictedIds[id];
    if (rec && Number(rec.restrictedUntil || 0) > now) {
      return { id, ...rec };
    }
  }
  return null;
}

function kickRestrictedTarget(targetId) {
  for (const [sockId, sock] of io.sockets.sockets.entries()) {
    const keys = getStrangerKeys(sock);
    if (keys.allIds.includes(targetId) || keys.ipKey === targetId) {
      if (strangerPairs.has(sockId) || strangerQueue.includes(sockId)) {
        leaveStrangerChat(sockId, true);
        sock.emit("stranger:left");
        sock.emit("call:error", { message: "Access restricted by Admin moderation." });
      }
      const user = users.get(sockId);
      if (user?.currentCallId) {
        endCall(user.currentCallId, "blocked");
      }
    }
  }
}

async function recordAbuseReport({ source, reporterSocket, reportedSocket, reporterName, reportedName, callId, reason }) {
  const repKeys = getStrangerKeys(reporterSocket);
  const tgtKeys = getStrangerKeys(reportedSocket);
  const reporterId = repKeys.primaryId;
  const reportedId = tgtKeys.primaryId.startsWith("stranger_sock:") && tgtKeys.ipKey
    ? tgtKeys.ipKey
    : tgtKeys.primaryId;
  const cleanReason = sanitizeChatText(reason || "Inappropriate behavior", 200) || "Inappropriate behavior";
  const extRepId = `rep_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
  const cleanRepName = sanitizeChatText(reporterName || "Anonymous", 30) || "Anonymous";
  const cleanTgtName = sanitizeChatText(reportedName || "Stranger", 30) || "Stranger";
  const cleanSource = source === "stranger_chat" ? "stranger_chat" : "voice_call";

  if (pgStore) {
    await pgStore.recordAbuseReport({
      externalReportId: extRepId,
      source: cleanSource,
      reporterKey: reporterId,
      reportedKey: reportedId,
      reportedIpKey: tgtKeys.ipKey || "",
      externalCallId: callId || null,
      reporterName: cleanRepName,
      reportedName: cleanTgtName,
      reason: cleanReason,
    });
    return;
  }

  ensurePaymentStores();
  if (!Array.isArray(db.reports)) db.reports = [];
  db.reports.unshift({
    id: extRepId,
    source: cleanSource,
    reporterName: cleanRepName,
    reportedName: cleanTgtName,
    reporterId,
    reportedId,
    reportedIpKey: tgtKeys.ipKey || "",
    callId: callId || null,
    reason: cleanReason,
    status: "pending",
    reviewedBy: null,
    reviewedAt: null,
    reviewNote: "",
    createdAt: new Date().toISOString(),
  });
  if (db.reports.length > 500) db.reports.length = 500;

  // Auto-restrict if >= 3 distinct reporters flag the same persistent ID
  if (reportedId && !reportedId.startsWith("stranger_sock:")) {
    const rec = db.restrictedIds[reportedId] || { reporters: [], restrictedUntil: 0, reason: "" };
    if (!Array.isArray(rec.reporters)) rec.reporters = [];
    if (!rec.reporters.includes(reporterId)) {
      rec.reporters.push(reporterId);
    }
    if (rec.reporters.length >= 3) {
      rec.restrictedUntil = Date.now() + 24 * 60 * 60 * 1000;
      rec.reason = rec.reason || "Automatic 24h restriction after 3 distinct safety reports";
      rec.restrictedBy = "auto_safety";
      rec.restrictedAt = new Date().toISOString();
    }
    db.restrictedIds[reportedId] = rec;
  }
}

function verifyAdminPinAttempt(req, res, suppliedPin) {
  if (!db.adminPin) {
    res.status(503).json({ error: "Admin PIN is not configured on this server." });
    return false;
  }
  const clientIp = getClientIp(req);
  const now = Date.now();
  const record = adminAuthFailures.get(clientIp);
  if (record && record.lockUntil > now) {
    const waitMin = Math.ceil((record.lockUntil - now) / 60000);
    res.status(429).json({
      error: `Too many failed Admin PIN attempts. Locked for ~${waitMin} min.`,
    });
    return false;
  }
  if (!timingSafeEqualStr(suppliedPin, db.adminPin)) {
    const failures = (record && record.lockUntil > 0 && record.lockUntil <= now ? 0 : record?.failures || 0) + 1;
    const lockUntil = failures >= ADMIN_MAX_FAILURES ? now + ADMIN_LOCKOUT_MS : 0;
    adminAuthFailures.set(clientIp, { failures, lockUntil });
    if (lockUntil) {
      securityMonitor.record({
        severity: "CRITICAL",
        category: "admin_lockout",
        title: "Admin login locked out after repeated invalid PIN attempts",
        summary: `${failures} failed Admin PIN attempts triggered 15m lockout`,
        affectedSystem: "admin_auth",
        accountAffected: true,
        actionTaken: "IP locked out for 15 minutes (HTTP 429)",
        ipHash: hashIpForModeration(clientIp),
      });
      res.status(429).json({
        error: "Too many failed Admin PIN attempts. Locked out for 15 minutes.",
      });
      return false;
    }
    if (failures >= 3) {
      securityMonitor.record({
        severity: "HIGH",
        category: "admin_login_failed",
        title: "Multiple failed Admin PIN login attempts",
        summary: `Failed attempt #${failures} of ${ADMIN_MAX_FAILURES}`,
        affectedSystem: "admin_auth",
        actionTaken: "Rejected with HTTP 401",
        ipHash: hashIpForModeration(clientIp),
      });
    }
    res.status(401).json({ error: "Invalid Admin PIN" });
    return false;
  }
  adminAuthFailures.delete(clientIp);
  return true;
}

function requireAdmin(req, res, next) {
  if (!db.adminPin) {
    return res.status(503).json({ error: "Admin PIN is not configured on this server." });
  }

  const authHeader = String(req.headers.authorization || "");
  if (authHeader.startsWith("Bearer ")) {
    const rawTok = authHeader.slice(7).trim();
    const sess = rawTok ? adminSessions.get(sha256Hex(rawTok)) : null;
    const now = Date.now();
    if (sess && sess.expiresAt > now && now - sess.lastSeenAt <= ADMIN_SESSION_IDLE_MS) {
      sess.lastSeenAt = now;
      req.adminActor = sess.actor;
      req.adminTokenHash = sha256Hex(rawTok);
      return next();
    }
    return res.status(401).json({ error: "Admin session expired. Please sign in again." });
  }

  const pin = String(req.headers["x-admin-pin"] || "");
  if (!verifyAdminPinAttempt(req, res, pin)) return;
  req.adminActor = "admin_pin_session";
  next();
}

app.post("/api/admin/login", asyncRoute(async (req, res) => {
  const pin = String(req.body?.pin || req.headers["x-admin-pin"] || "");
  if (!verifyAdminPinAttempt(req, res, pin)) return;
  const rawTok = crypto.randomBytes(32).toString("hex");
  const tokHash = sha256Hex(rawTok);
  const now = Date.now();
  const expiresAt = now + ADMIN_SESSION_MAX_MS;
  adminSessions.set(tokHash, {
    actor: "admin_pin_session",
    createdAt: now,
    lastSeenAt: now,
    expiresAt,
  });
  if (pgStore) {
    await pgStore.appendAdminAuditLog({
      externalLogId: `adm_${now}_${crypto.randomBytes(3).toString("hex")}`,
      action: "admin_login",
      actor: "admin_pin_session",
      target: "session",
      details: "Signed in with Admin PIN (bearer session issued)",
    });
  } else {
    appendAdminAuditLog("admin_login", "admin_pin_session", "session", "Signed in with Admin PIN");
    saveDb(db);
  }
  return res.json({ ok: true, adminToken: rawTok, expiresAt });
}));

app.post("/api/admin/logout", requireAdmin, asyncRoute(async (req, res) => {
  if (req.adminTokenHash) {
    adminSessions.delete(req.adminTokenHash);
  }
  return res.json({ ok: true });
}));

app.get("/api/stranger/token", (req, res) => {
  const existing = String(req.headers["x-stranger-token"] || req.query.token || "").trim();
  if (verifySignedAnonToken(existing)) {
    return res.json({ token: existing, reused: true });
  }
  const clientIp = getClientIp(req);
  const tokenLimit = checkRateLimit(ipRateLimits, `${clientIp}:stranger_token`, 20, 60 * 60 * 1000);
  if (!tokenLimit.allowed) {
    return res.status(429).json({ error: "Too many session requests from this network." });
  }
  const token = mintSignedAnonToken();
  return res.json({ token, reused: false });
});

app.get("/api/admin/overview", requireAdmin, asyncRoute(async (req, res) => {
  if (pgStore) {
    try {
      const ov = await pgStore.getAdminOverviewAdmin();
      if (!Array.isArray(ov.securityIncidents) || ov.securityIncidents.length === 0) {
        ov.securityIncidents = await securityMonitor.listRecent(60);
      }
      if (Number(ov.stats?.walletMismatches || 0) > 0) {
        securityMonitor.record({
          severity: "CRITICAL",
          category: "wallet_reconciliation_mismatch",
          title: "Wallet balance vs transaction ledger mismatch detected",
          summary: `Detected ${ov.stats.walletMismatches} wallet mismatch(es)`,
          affectedSystem: "postgres_ledger",
          financialAffected: true,
          actionTaken: "Flagged in Admin Overview",
        });
      }
      return res.json(ov);
    } catch (err) {
      return res.status(500).json({ error: "Failed to load admin overview." });
    }
  }
  ensurePaymentStores();
  const now = Date.now();
  const callsArr = Array.isArray(db.calls) ? db.calls : [];
  const totalRevenue = callsArr.reduce((sum, c) => sum + Number(c?.totalCharged || 0), 0);
  const totalHostShare = callsArr.reduce((sum, c) => sum + Number(c?.hostEarned || 0), 0);

  const hostsList = Object.values(db.hosts || {}).map(({ hostPinHash, ...safeHost }) => {
    const earned = Number(safeHost.totalEarned || 0);
    const paid = Number(safeHost.totalPaid || 0);
    return {
      ...safeHost,
      status: safeHost.status || "approved",
      statusReason: safeHost.statusReason || "",
      hasPin: Boolean(hostPinHash),
      totalEarned: Number(earned.toFixed(2)),
      totalPaid: Number(paid.toFixed(2)),
      unpaid: Math.max(0, Number((earned - paid).toFixed(2))),
    };
  });

  const callersList = Object.values(db.callers || {}).map((c) => {
    const id = `caller:${c.phone}`;
    const rec = db.restrictedIds[id];
    const activeUntil = rec && Number(rec.restrictedUntil || 0) > now ? Number(rec.restrictedUntil) : 0;
    const rawPhone = String(c.phone || "");
    return {
      id,
      phoneMasked: rawPhone.length >= 4 ? `******${rawPhone.slice(-4)}` : rawPhone,
      name: c.name || "Caller",
      balance: Math.max(0, Number(Number(c.balance || 0).toFixed(2))),
      totalSpent: Math.max(0, Number(Number(c.totalSpent || 0).toFixed(2))),
      isRestricted: activeUntil > now,
      restrictedUntil: activeUntil,
      restrictionReason: rec?.reason || "",
    };
  });

  const paymentsList = Object.values(db.payments || {})
    .map((p) => {
      const rawPhone = String(p.phone || "");
      return {
        orderId: p.orderId,
        phoneMasked: rawPhone.length >= 4 ? `******${rawPhone.slice(-4)}` : rawPhone,
        amount: Number(p.amount || 0),
        currency: p.currency || "INR",
        status: p.credited ? "captured" : "pending",
        paymentId: p.paymentId || "",
        createdAt: p.createdAt || null,
        creditedAt: p.creditedAt || null,
      };
    })
    .sort((a, b) => String(b.createdAt || "").localeCompare(String(a.createdAt || "")));

  const reports = (db.reports || []).slice(0, 150).map((r) => {
    const rec = r.reportedId ? db.restrictedIds[r.reportedId] : null;
    const activeUntil = rec && Number(rec.restrictedUntil || 0) > now ? Number(rec.restrictedUntil) : 0;
    return {
      ...r,
      source: r.source || "voice_call",
      sourceLabel: r.source === "stranger_chat" ? "Stranger Chat" : "Voice Call",
      status: r.status || "pending",
      reviewedBy: r.reviewedBy || null,
      reviewedAt: r.reviewedAt || null,
      reviewNote: r.reviewNote || "",
      isRestricted: activeUntil > now,
      restrictedUntil: activeUntil,
      restrictionReason: rec?.reason || "",
    };
  });

  const restrictions = Object.entries(db.restrictedIds || {})
    .filter(([, rec]) => Number(rec?.restrictedUntil || 0) > now)
    .map(([id, rec]) => ({
      id,
      reason: rec.reason || "Restricted",
      restrictedUntil: Number(rec.restrictedUntil),
      restrictedBy: rec.restrictedBy || "auto_safety",
      restrictedAt: rec.restrictedAt || null,
      reporterCount: Array.isArray(rec.reporters) ? rec.reporters.length : 0,
    }))
    .sort((a, b) => b.restrictedUntil - a.restrictedUntil);

  const totalWalletLiability = callersList.reduce((sum, c) => sum + c.balance, 0);
  const totalUnpaidPayouts = hostsList.reduce((sum, h) => sum + h.unpaid, 0);
  const totalPaidOut = hostsList.reduce((sum, h) => sum + h.totalPaid, 0);
  const capturedPaymentsTotal = paymentsList
    .filter((p) => p.status === "captured")
    .reduce((sum, p) => sum + p.amount, 0);

  res.json({
    totalRevenue: Number(totalRevenue.toFixed(2)),
    platformProfit: Number((totalRevenue - totalHostShare).toFixed(2)),
    totalHostShare: Number(totalHostShare.toFixed(2)),
    commissionRatePct: Math.round(HOST_SHARE * 100),
    stats: {
      totalWalletLiability: Number(totalWalletLiability.toFixed(2)),
      totalUnpaidPayouts: Number(totalUnpaidPayouts.toFixed(2)),
      totalPaidOut: Number(totalPaidOut.toFixed(2)),
      totalCallers: callersList.length,
      totalHosts: hostsList.length,
      pendingHosts: hostsList.filter((h) => h.status === "pending").length,
      suspendedHosts: hostsList.filter((h) => h.status === "suspended" || h.status === "rejected").length,
      pendingReports: (db.reports || []).filter((r) => !r.status || r.status === "pending").length,
      capturedPaymentsTotal: Number(capturedPaymentsTotal.toFixed(2)),
      pendingPaymentOrders: paymentsList.filter((p) => p.status !== "captured").length,
      walletMismatches: 0,
    },
    hosts: hostsList,
    callers: callersList,
    calls: callsArr.slice(0, 150).map(({ callerPhone, ...safeCall }) => safeCall),
    payments: paymentsList.slice(0, 150),
    payouts: (db.payouts || []).slice(0, 150),
    reports,
    restrictions,
    restrictedCount: restrictions.length,
    auditLogs: (db.adminAuditLogs || []).slice(0, 60),
    securityIncidents: await securityMonitor.listRecent(60),
  });
}));

app.post("/api/admin/moderation/ban", requireAdmin, asyncRoute(async (req, res) => {
  const targetId = sanitizeChatText(req.body.targetId, 120);
  if (!targetId || targetId.startsWith("stranger_sock:")) {
    return res.status(400).json({ error: "Valid target user ID is required for restriction." });
  }
  const cleanReason = sanitizeChatText(req.body.reason || "Restricted by Admin after safety review", 200) || "Restricted by Admin";
  const parsedHours = Number(req.body.durationHours);
  const hours = Number.isFinite(parsedHours) ? Math.min(8760, Math.max(1, Math.floor(parsedHours))) : 24;

  if (pgStore) {
    const pgBan = await pgStore.banTargetAdmin({
      targetId,
      reason: cleanReason,
      hours,
      alsoBanNetwork: Boolean(req.body.alsoBanNetwork),
      reportIpTarget: sanitizeChatText(req.body.reportIpTarget, 80),
      actor: req.adminActor,
    });
    kickRestrictedTarget(targetId);
    if (pgBan.networkIdBanned) kickRestrictedTarget(pgBan.networkIdBanned);
    return res.json({
      ok: true,
      targetId,
      restrictedUntil: pgBan.restrictedUntil,
      reason: cleanReason,
      durationHours: hours,
    });
  }

  ensurePaymentStores();
  const restrictedUntil = Date.now() + hours * 60 * 60 * 1000;

  const existing = db.restrictedIds[targetId] || { reporters: [] };
  db.restrictedIds[targetId] = {
    ...existing,
    restrictedUntil,
    reason: cleanReason,
    restrictedBy: req.adminActor || "admin_pin_session",
    restrictedAt: new Date().toISOString(),
  };

  let networkIdBanned = null;
  if (req.body.alsoBanNetwork && req.body.reportIpTarget) {
    const netTarget = sanitizeChatText(req.body.reportIpTarget, 80);
    if (netTarget.startsWith("ip:")) {
      db.restrictedIds[netTarget] = {
        reporters: [],
        restrictedUntil,
        reason: `${cleanReason} (network restriction)`,
        restrictedBy: req.adminActor || "admin_pin_session",
        restrictedAt: new Date().toISOString(),
      };
      networkIdBanned = netTarget;
    }
  }

  if (Array.isArray(db.reports)) {
    for (const r of db.reports) {
      if (r.reportedId === targetId || (networkIdBanned && r.reportedIpKey === networkIdBanned)) {
        r.status = "action_taken";
        r.reviewedBy = req.adminActor || "admin_pin_session";
        r.reviewedAt = new Date().toISOString();
      }
    }
  }

  appendAdminAuditLog("moderation_ban", req.adminActor, targetId, `${hours}h: ${cleanReason}`);
  saveDb(db);
  kickRestrictedTarget(targetId);
  if (networkIdBanned) kickRestrictedTarget(networkIdBanned);

  return res.json({
    ok: true,
    targetId,
    restrictedUntil,
    reason: cleanReason,
    durationHours: hours,
  });
}));

app.post("/api/admin/moderation/unban", requireAdmin, asyncRoute(async (req, res) => {
  const targetId = sanitizeChatText(req.body.targetId, 120);
  if (!targetId) {
    return res.status(400).json({ error: "Target ID is required." });
  }
  if (pgStore) {
    const okUnban = await pgStore.unbanTargetAdmin({ targetId, actor: req.adminActor });
    if (!okUnban) return res.status(404).json({ error: "Restriction record not found." });
    return res.json({ ok: true, targetId });
  }
  ensurePaymentStores();
  const existing = db.restrictedIds[targetId];
  if (!existing) {
    return res.status(404).json({ error: "Restriction record not found." });
  }
  db.restrictedIds[targetId] = {
    reporters: [],
    restrictedUntil: 0,
    reason: "",
    unbannedBy: req.adminActor || "admin_pin_session",
    unbannedAt: new Date().toISOString(),
  };
  appendAdminAuditLog("moderation_unban", req.adminActor, targetId, "Restriction cleared");
  saveDb(db);
  return res.json({ ok: true, targetId });
}));

app.post("/api/admin/moderation/review", requireAdmin, asyncRoute(async (req, res) => {
  const reportId = sanitizeChatText(req.body.reportId, 120);
  const statusRaw = String(req.body.status || "reviewed").trim().toLowerCase();
  const allowedStatuses = new Set(["reviewed", "dismissed", "action_taken", "pending"]);
  if (!reportId || !allowedStatuses.has(statusRaw)) {
    return res.status(400).json({ error: "Valid reportId and status (reviewed/dismissed/action_taken) are required." });
  }
  const reviewNote = sanitizeChatText(req.body.reviewNote || "", 200);
  if (pgStore) {
    const rev = await pgStore.reviewReportAdmin({ reportId, status: statusRaw, reviewNote, actor: req.adminActor });
    if (!rev) return res.status(404).json({ error: "Safety report not found." });
    return res.json({ ok: true, reportId: rev.reportId, status: rev.status, reviewedAt: rev.reviewedAt });
  }
  ensurePaymentStores();
  const report = (db.reports || []).find((r) => r.id === reportId);
  if (!report) {
    return res.status(404).json({ error: "Safety report not found." });
  }
  report.status = statusRaw;
  report.reviewedBy = req.adminActor || "admin_pin_session";
  report.reviewedAt = new Date().toISOString();
  report.reviewNote = sanitizeChatText(req.body.reviewNote || "", 200);
  appendAdminAuditLog("moderation_review", req.adminActor, reportId, `${report.status}: ${report.reviewNote}`);
  saveDb(db);
  return res.json({ ok: true, reportId, status: report.status, reviewedAt: report.reviewedAt });
}));

// ============================================================
// CUSTOMER & HOST SUPPORT TICKETS MODULE
// ============================================================
const SUPPORT_CATEGORIES = new Set([
  "billing_wallet",
  "refund_review",
  "safety_complaint",
  "technical_audio",
  "host_earnings",
  "privacy_dpdp",
  "other",
]);
const SUPPORT_STATUSES = new Set(["open", "in_progress", "resolved"]);
const SUPPORT_PRIORITIES = new Set(["normal", "escalated"]);
const MAX_OPEN_SUPPORT_TICKETS = 3;
const HOST_SUPPORT_SESSION_MAX_MS = 12 * 60 * 60 * 1000; // 12 hours
const hostSupportSessions = new Map(); // sha256(token) -> { hostCode, displayName, expiresAt }
const supportCreateLimiter = new Map();
const supportReadLimiter = new Map();

function pruneExpiredHostSupportSessions(nowMs = Date.now()) {
  let pruned = 0;
  for (const [hash, rec] of hostSupportSessions.entries()) {
    if (!rec || nowMs > rec.expiresAt) {
      hostSupportSessions.delete(hash);
      pruned += 1;
    }
  }
  return pruned;
}

const hostSupportPruneTimer = setInterval(() => {
  pruneExpiredHostSupportSessions();
}, 10 * 60 * 1000);
if (typeof hostSupportPruneTimer.unref === "function") {
  hostSupportPruneTimer.unref();
}

function issueHostSupportToken(hostCode, displayName) {
  pruneExpiredHostSupportSessions();
  const code = String(hostCode || "").trim().toUpperCase();
  const raw = crypto.randomBytes(24).toString("hex");
  const hash = sha256Hex(raw);
  hostSupportSessions.set(hash, {
    hostCode: code,
    displayName: String(displayName || code),
    expiresAt: Date.now() + HOST_SUPPORT_SESSION_MAX_MS,
  });
  return raw;
}

function revokeHostSupportSessions(hostCode) {
  const code = String(hostCode || "").trim().toUpperCase();
  for (const [hash, rec] of hostSupportSessions.entries()) {
    if (rec.hostCode === code) {
      hostSupportSessions.delete(hash);
    }
  }
}

async function verifyHostSupportCredentials(rawCode, rawToken) {
  const code = String(rawCode || "").trim().toUpperCase();
  const token = String(rawToken || "").trim();
  if (!code || !token || token.length < 16) return null;
  const hash = sha256Hex(token);
  const sess = hostSupportSessions.get(hash);
  if (!sess || sess.hostCode !== code) return null;
  if (Date.now() > sess.expiresAt) {
    hostSupportSessions.delete(hash);
    return null;
  }
  const hostRecord = pgStore ? await pgStore.getHostByCode(code) : db.hosts[code];
  if (!hostRecord || String(hostRecord.status || "approved") !== "approved") {
    hostSupportSessions.delete(hash);
    return null;
  }
  return {
    role: "host",
    key: code,
    name: String(hostRecord.displayName || sess.displayName || code),
  };
}

async function authenticateSupportRequester(req) {
  const hostCode = String(req.headers["x-host-code"] || "").trim().toUpperCase();
  const hostToken = String(req.headers["x-host-token"] || "").trim();
  if (hostCode || hostToken) {
    return verifyHostSupportCredentials(hostCode, hostToken);
  }
  const { phone, sessionToken } = readCallerAuthHeaders(req);
  if (!phone || !sessionToken) return null;
  const caller = await verifyCallerCredentials(phone, sessionToken);
  if (!caller) return null;
  return {
    role: "caller",
    key: phone,
    name: String(caller.displayName || `Caller ${phone.slice(-4)}`),
  };
}

function ensureSupportStore() {
  if (!Array.isArray(db.supportTickets)) db.supportTickets = [];
}

function formatTicketForRequester(t) {
  return {
    ticketCode: t.ticketCode,
    requesterRole: t.requesterRole,
    category: t.category,
    priority: t.priority,
    status: t.status,
    subject: t.subject,
    description: t.description,
    relatedRef: t.relatedRef || "",
    adminReply: t.adminReply || "",
    createdAt: t.createdAt,
    updatedAt: t.updatedAt,
    resolvedAt: t.resolvedAt || null,
  };
}

function formatTicketForAdmin(t) {
  return {
    ticketCode: t.ticketCode,
    requesterRole: t.requesterRole,
    requesterMasked:
      t.requesterRole === "caller"
        ? `******${String(t.requesterKey || "").slice(-4)}`
        : String(t.requesterKey || ""),
    requesterName: t.requesterName || "",
    category: t.category,
    priority: t.priority,
    status: t.status,
    subject: t.subject,
    description: t.description,
    relatedRef: t.relatedRef || "",
    adminReply: t.adminReply || "",
    adminPrivateNote: t.adminPrivateNote || "",
    handledBy: t.handledBy || "",
    escalatedAt: t.escalatedAt || null,
    resolvedAt: t.resolvedAt || null,
    createdAt: t.createdAt,
    updatedAt: t.updatedAt,
  };
}

app.post("/api/support/tickets", asyncRoute(async (req, res) => {
  const requester = await authenticateSupportRequester(req);
  if (!requester) {
    return res.status(401).json({ error: "Please sign in as a customer or host to submit a support ticket." });
  }
  const ipHash = hashIpForModeration(getClientIp(req));
  if (!checkRateLimit(supportCreateLimiter, `${requester.role}:${requester.key}`, 5, 15 * 60 * 1000).allowed ||
      !checkRateLimit(supportCreateLimiter, `ip:${ipHash}`, 10, 15 * 60 * 1000).allowed) {
    return res.status(429).json({ error: "Too many support requests submitted recently. Please wait a few minutes." });
  }

  const category = String(req.body?.category || "").trim().toLowerCase();
  if (!SUPPORT_CATEGORIES.has(category)) {
    return res.status(400).json({ error: "Please select a valid support category." });
  }
  const subject = sanitizeChatText(req.body?.subject || "", 120);
  const description = sanitizeChatText(req.body?.description || "", 1000);
  const relatedRef = sanitizeChatText(req.body?.relatedRef || "", 80);

  if (subject.length < 3) {
    return res.status(400).json({ error: "Please enter a brief subject (at least 3 characters)." });
  }
  if (description.length < 5) {
    return res.status(400).json({ error: "Please describe your issue (at least 5 characters)." });
  }

  const ticketCode = `KC-SUP-${Date.now().toString().slice(-6)}-${crypto.randomBytes(2).toString("hex").toUpperCase()}`;

  if (pgStore) {
    const atomicRes = await pgStore.createSupportTicketAtomic({
      ticketCode,
      requesterRole: requester.role,
      requesterKey: requester.key,
      requesterName: requester.name,
      category,
      subject,
      description,
      relatedRef,
      maxOpen: MAX_OPEN_SUPPORT_TICKETS,
    });
    if (!atomicRes.ok && atomicRes.code === "max_open_tickets") {
      return res.status(429).json({
        error: `You already have ${MAX_OPEN_SUPPORT_TICKETS} open support tickets. Please wait for an existing ticket to be reviewed before opening a new one.`,
      });
    }
    return res.status(201).json({ ok: true, ticket: atomicRes.ticket });
  }

  ensureSupportStore();
  const openCount = db.supportTickets.filter(
    (t) => t.requesterRole === requester.role && t.requesterKey === requester.key && t.status === "open"
  ).length;
  if (openCount >= MAX_OPEN_SUPPORT_TICKETS) {
    return res.status(429).json({
      error: `You already have ${MAX_OPEN_SUPPORT_TICKETS} open support tickets. Please wait for an existing ticket to be reviewed before opening a new one.`,
    });
  }

  const nowIso = new Date().toISOString();
  const record = {
    ticketCode,
    requesterRole: requester.role,
    requesterKey: requester.key,
    requesterName: requester.name,
    category,
    priority: "normal",
    status: "open",
    subject,
    description,
    relatedRef,
    adminReply: "",
    adminPrivateNote: "",
    handledBy: "",
    escalatedAt: null,
    resolvedAt: null,
    createdAt: nowIso,
    updatedAt: nowIso,
  };
  db.supportTickets.unshift(record);
  if (db.supportTickets.length > 1000) db.supportTickets.length = 1000;
  saveDb(db);
  return res.status(201).json({ ok: true, ticket: formatTicketForRequester(record) });
}));

app.get("/api/support/tickets", asyncRoute(async (req, res) => {
  const requester = await authenticateSupportRequester(req);
  if (!requester) {
    return res.status(401).json({ error: "Please sign in to view your support tickets." });
  }
  if (!checkRateLimit(supportReadLimiter, `${requester.role}:${requester.key}`, 30, 5 * 60 * 1000).allowed) {
    return res.status(429).json({ error: "Too many support ticket lookups. Please wait a moment and try again." });
  }
  if (pgStore) {
    const tickets = await pgStore.listSupportTicketsForRequester(requester.role, requester.key, 50);
    return res.json({ ok: true, tickets });
  }
  ensureSupportStore();
  const tickets = db.supportTickets
    .filter((t) => t.requesterRole === requester.role && t.requesterKey === requester.key)
    .slice(0, 50)
    .map(formatTicketForRequester);
  return res.json({ ok: true, tickets });
}));

app.get("/api/support/tickets/:code", asyncRoute(async (req, res) => {
  const requester = await authenticateSupportRequester(req);
  if (!requester) {
    return res.status(401).json({ error: "Please sign in to view this support ticket." });
  }
  if (!checkRateLimit(supportReadLimiter, `${requester.role}:${requester.key}`, 30, 5 * 60 * 1000).allowed) {
    return res.status(429).json({ error: "Too many support ticket lookups. Please wait a moment and try again." });
  }
  const code = String(req.params.code || "").trim().toUpperCase();
  if (pgStore) {
    const match = await pgStore.getSupportTicketForRequester(requester.role, requester.key, code);
    if (!match) return res.status(404).json({ error: "Support ticket not found." });
    return res.json({ ok: true, ticket: match });
  }
  ensureSupportStore();
  const match = db.supportTickets.find(
    (t) => t.ticketCode === code && t.requesterRole === requester.role && t.requesterKey === requester.key
  );
  if (!match) return res.status(404).json({ error: "Support ticket not found." });
  return res.json({ ok: true, ticket: formatTicketForRequester(match) });
}));

app.get("/api/admin/support/tickets", requireAdmin, asyncRoute(async (_req, res) => {
  let tickets;
  if (pgStore) {
    tickets = await pgStore.listSupportTicketsAdmin(200);
  } else {
    ensureSupportStore();
    const priRank = (p) => (p === "escalated" ? 0 : 1);
    const stRank = (s) => (s === "open" ? 0 : s === "in_progress" ? 1 : 2);
    tickets = [...db.supportTickets]
      .sort((a, b) => {
        const pd = priRank(a.priority) - priRank(b.priority);
        if (pd !== 0) return pd;
        const sd = stRank(a.status) - stRank(b.status);
        if (sd !== 0) return sd;
        return String(b.createdAt || "").localeCompare(String(a.createdAt || ""));
      })
      .slice(0, 200)
      .map(formatTicketForAdmin);
  }
  const summary = {
    total: tickets.length,
    open: tickets.filter((t) => t.status === "open").length,
    inProgress: tickets.filter((t) => t.status === "in_progress").length,
    resolved: tickets.filter((t) => t.status === "resolved").length,
    escalated: tickets.filter((t) => t.priority === "escalated" && t.status !== "resolved").length,
  };
  return res.json({ ok: true, summary, tickets });
}));

app.post("/api/admin/support/tickets/:code", requireAdmin, asyncRoute(async (req, res) => {
  const ticketCode = String(req.params.code || "").trim().toUpperCase();
  if (!ticketCode) return res.status(400).json({ error: "Ticket code is required." });

  const statusRaw = req.body?.status !== undefined ? String(req.body.status).trim().toLowerCase() : undefined;
  const priorityRaw = req.body?.priority !== undefined ? String(req.body.priority).trim().toLowerCase() : undefined;
  if (statusRaw !== undefined && !SUPPORT_STATUSES.has(statusRaw)) {
    return res.status(400).json({ error: "Status must be open, in_progress, or resolved." });
  }
  if (priorityRaw !== undefined && !SUPPORT_PRIORITIES.has(priorityRaw)) {
    return res.status(400).json({ error: "Priority must be normal or escalated." });
  }

  const adminReply = req.body?.adminReply !== undefined ? sanitizeChatText(req.body.adminReply, 1000) : undefined;
  const adminPrivateNote = req.body?.adminPrivateNote !== undefined ? sanitizeChatText(req.body.adminPrivateNote, 1000) : undefined;

  let updated;
  if (pgStore) {
    updated = await pgStore.updateSupportTicketAdmin({
      ticketCode,
      status: statusRaw,
      priority: priorityRaw,
      adminReply,
      adminPrivateNote,
      actor: req.adminActor,
    });
    if (!updated) return res.status(404).json({ error: "Support ticket not found." });
  } else {
    ensureSupportStore();
    const rec = db.supportTickets.find((t) => t.ticketCode === ticketCode);
    if (!rec) return res.status(404).json({ error: "Support ticket not found." });
    const nowIso = new Date().toISOString();
    if (statusRaw !== undefined) rec.status = statusRaw;
    if (priorityRaw !== undefined) rec.priority = priorityRaw;
    if (adminReply !== undefined) rec.adminReply = adminReply;
    if (adminPrivateNote !== undefined) rec.adminPrivateNote = adminPrivateNote;
    rec.handledBy = req.adminActor || "admin_pin_session";
    rec.escalatedAt = rec.priority === "escalated" ? rec.escalatedAt || nowIso : null;
    rec.resolvedAt = rec.status === "resolved" ? rec.resolvedAt || nowIso : null;
    rec.updatedAt = nowIso;
    const detailSummary = `status=${rec.status}, priority=${rec.priority}${rec.adminPrivateNote ? `, note=${rec.adminPrivateNote.slice(0, 120)}` : ""}`;
    appendAdminAuditLog("support_ticket_update", req.adminActor, ticketCode, detailSummary);
    saveDb(db);
    updated = formatTicketForAdmin(rec);
  }

  if (priorityRaw === "escalated") {
    securityMonitor.record({
      severity: "HIGH",
      category: "support_ticket_escalated",
      title: `Support ticket escalated: ${ticketCode}`,
      summary: `Admin escalated ${updated.requesterRole} support ticket (${updated.category}) for priority review.`,
      affectedSystem: "support_tickets",
      accountAffected: true,
      actionTaken: "Ticket flagged as Escalated in Admin queue",
      ipHash: hashIpForModeration(getClientIp(req)),
      targetRef: ticketCode.slice(0, 32),
    });
  }

  return res.json({ ok: true, ticket: updated });
}));

app.post("/api/admin/hosts", requireAdmin, asyncRoute(async (req, res) => {
  const rawCode = String(req.body.code || "").trim().toUpperCase().replace(/[^A-Z0-9_-]/g, "");
  const displayName = String(req.body.displayName || "").trim().slice(0, 24);
  if (!rawCode || !displayName) {
    return res.status(400).json({ error: "Host Code and Display Name are required." });
  }
  const hostPin = String(req.body.hostPin || "").trim();
  const WEAK_HOST_PINS = new Set(["000000", "111111", "123456", "654321", "123123", "999999"]);
  if (hostPin.length < 6 || WEAK_HOST_PINS.has(hostPin)) {
    return res.status(400).json({ error: "A strong Host PIN of at least 6 characters is required." });
  }
  const validGenders = new Set(["Female", "Male", "Other"]);
  const cleanGender = validGenders.has(req.body.gender) ? req.body.gender : "Female";
  const cleanLang = String(req.body.language || "Malayalam / English").trim().slice(0, 40) || "Malayalam / English";
  const parsedRate = Number(req.body.ratePerMin);
  if (req.body.ratePerMin !== undefined && req.body.ratePerMin !== "" && (!Number.isFinite(parsedRate) || parsedRate < 5 || parsedRate > 500)) {
    return res.status(400).json({ error: "Host rate must be between ₹5 and ₹500/min." });
  }
  const cleanRate = Number.isFinite(parsedRate) ? Number(parsedRate.toFixed(2)) : 10;
  const allowedStatuses = new Set(["approved", "pending", "suspended", "rejected"]);
  const reqStatus = String(req.body.status || "approved").trim().toLowerCase();
  const cleanStatus = allowedStatuses.has(reqStatus) ? reqStatus : "approved";

  if (pgStore) {
    const existing = await pgStore.getHostByCode(rawCode);
    if (existing) return res.status(409).json({ error: "That Host Code already exists." });
    const createdHost = await pgStore.createHostAdmin({
      code: rawCode,
      displayName,
      gender: cleanGender,
      language: cleanLang,
      ratePerMin: cleanRate,
      pinHash: hostPin ? hashHostPin(hostPin) : "",
      status: cleanStatus,
      actor: req.adminActor,
    });
    return res.json({ host: createdHost });
  }

  if (db.hosts[rawCode]) {
    return res.status(409).json({ error: "That Host Code already exists." });
  }

  db.hosts[rawCode] = {
    code: rawCode,
    displayName,
    gender: cleanGender,
    language: cleanLang,
    ratePerMin: cleanRate,
    status: cleanStatus,
    statusReason: "",
    statusUpdatedAt: new Date().toISOString(),
    hostPinHash: hostPin ? hashHostPin(hostPin) : "",
    upiId: "",
    totalEarned: 0,
    totalPaid: 0,
    totalMinutes: 0,
  };
  appendAdminAuditLog("host_create", req.adminActor, rawCode, `₹${cleanRate}/min (${cleanStatus})`);
  saveDb(db);
  const { hostPinHash, ...safeHost } = db.hosts[rawCode];
  res.json({ host: { ...safeHost, hasPin: Boolean(hostPinHash) } });
}));

app.post("/api/admin/hosts/:code/status", requireAdmin, asyncRoute(async (req, res) => {
  const code = String(req.params.code || "").trim().toUpperCase();
  const newStatus = String(req.body.status || "").trim().toLowerCase();
  const allowed = new Set(["approved", "pending", "suspended", "rejected"]);
  if (!allowed.has(newStatus)) {
    return res.status(400).json({ error: "Invalid status. Use approved, pending, suspended, or rejected." });
  }
  const reason = sanitizeChatText(req.body.reason || "", 200);

  let safeUpdatedHost;
  if (pgStore) {
    safeUpdatedHost = await pgStore.updateHostStatusAdmin({ code, status: newStatus, reason, actor: req.adminActor });
    if (!safeUpdatedHost) return res.status(404).json({ error: "Host not found" });
  } else {
    const host = db.hosts[code];
    if (!host) return res.status(404).json({ error: "Host not found" });
    host.status = newStatus;
    host.statusReason = reason;
    host.statusUpdatedAt = new Date().toISOString();
    appendAdminAuditLog("host_status", req.adminActor, code, `${newStatus}${reason ? `: ${reason}` : ""}`);
    saveDb(db);
    const { hostPinHash, ...rest } = host;
    safeUpdatedHost = { ...rest, hasPin: Boolean(hostPinHash) };
  }

  if (newStatus !== "approved") {
    revokeHostSupportSessions(code);
    const liveSockId = hostSockets.get(code);
    if (liveSockId) {
      const liveUser = users.get(liveSockId);
      if (liveUser?.currentCallId) {
        endCall(liveUser.currentCallId, "blocked");
      }
      const sockObj = io.sockets.sockets.get(liveSockId);
      if (sockObj) {
        sockObj.emit("register:error", {
          message: newStatus === "rejected"
            ? "Your Host account was rejected by Admin."
            : "Your Host account was suspended by Admin.",
        });
        sockObj.disconnect(true);
      }
      hostSockets.delete(code);
      users.delete(liveSockId);
      broadcastHosts();
    }
  }

  return res.json({ ok: true, host: safeUpdatedHost });
}));

app.post("/api/admin/hosts/:code/rate", requireAdmin, asyncRoute(async (req, res) => {
  const code = String(req.params.code || "").trim().toUpperCase();
  const parsedRate = Number(req.body.ratePerMin);
  if (!Number.isFinite(parsedRate) || parsedRate < 5 || parsedRate > 500) {
    return res.status(400).json({ error: "Rate must be between ₹5 and ₹500/min." });
  }
  const cleanRate = Number(parsedRate.toFixed(2));

  let safeUpdatedHost;
  if (pgStore) {
    safeUpdatedHost = await pgStore.updateHostRateAdmin({ code, ratePerMin: cleanRate, actor: req.adminActor });
    if (!safeUpdatedHost) return res.status(404).json({ error: "Host not found" });
  } else {
    const host = db.hosts[code];
    if (!host) return res.status(404).json({ error: "Host not found" });
    const oldRate = host.ratePerMin;
    host.ratePerMin = cleanRate;
    appendAdminAuditLog("host_rate_update", req.adminActor, code, `₹${oldRate} -> ₹${cleanRate}/min`);
    saveDb(db);
    const { hostPinHash, ...rest } = host;
    safeUpdatedHost = { ...rest, hasPin: Boolean(hostPinHash) };
  }

  const liveSockId = hostSockets.get(code);
  const liveUser = liveSockId ? users.get(liveSockId) : null;
  if (liveUser) {
    liveUser.ratePerMin = cleanRate;
    io.to(liveSockId).emit("user:registered", {
      ...liveUser,
      hostSessionToken: undefined,
    });
    broadcastHosts();
  }

  return res.json({ ok: true, host: safeUpdatedHost });
}));

app.post("/api/admin/hosts/:code/reset-pin", requireAdmin, asyncRoute(async (req, res) => {
  const code = String(req.params.code || "").trim().toUpperCase();
  const newPin = String(req.body?.hostPin || req.body?.newPin || "").trim();
  const WEAK_HOST_PINS = new Set(["000000", "111111", "123456", "654321", "123123", "999999"]);
  if (newPin.length < 6 || newPin.length > 24 || WEAK_HOST_PINS.has(newPin)) {
    return res.status(400).json({ error: "A strong Host PIN (6–24 characters, non-trivial) is required." });
  }
  const newHash = hashHostPin(newPin);
  let safeUpdatedHost;
  if (pgStore) {
    safeUpdatedHost = await pgStore.updateHostPinAdmin({ code, pinHash: newHash, actor: req.adminActor });
    if (!safeUpdatedHost) return res.status(404).json({ error: "Host not found" });
  } else {
    const host = db.hosts[code];
    if (!host) return res.status(404).json({ error: "Host not found" });
    host.hostPinHash = newHash;
    appendAdminAuditLog("host_pin_reset", req.adminActor, code, "Host PIN rotated by Admin (salted scrypt hash updated)");
    saveDb(db);
    const { hostPinHash, ...rest } = host;
    safeUpdatedHost = { ...rest, hasPin: Boolean(hostPinHash) };
  }

  hostAuthFailures.delete(`code:${code}`);
  securityMonitor.record({
    severity: "MEDIUM",
    category: "host_pin_reset",
    title: "Host PIN reset by Admin",
    summary: `Admin rotated Host PIN hash for ${code}`,
    affectedSystem: "admin_hosts",
    accountAffected: true,
    actionTaken: "Updated salted scrypt hash and cleared lockouts",
    ipHash: hashIpForModeration(getClientIp(req)),
    targetRef: code.slice(0, 32),
  });

  // Invalidate any idle live host socket and support sessions so stale sessions must sign in with the new PIN
  revokeHostSupportSessions(code);
  const liveSockId = hostSockets.get(code);
  if (liveSockId) {
    const liveUser = users.get(liveSockId);
    if (liveUser && !liveUser.currentCallId) {
      const sockObj = io.sockets.sockets.get(liveSockId);
      if (sockObj) {
        sockObj.emit("session:replaced", { message: "Your Host PIN was reset by Admin. Please sign in with your new PIN." });
        users.delete(liveSockId);
        sockObj.disconnect(true);
      }
      hostSockets.delete(code);
      broadcastHosts();
    }
  }

  return res.json({ ok: true, host: safeUpdatedHost });
}));

app.post("/api/admin/hosts/:code/pay", requireAdmin, asyncRoute(async (req, res) => {
  const code = String(req.params.code || "").trim().toUpperCase();
  const note = sanitizeChatText(req.body?.note || "Manual UPI settlement", 160) || "Manual UPI settlement";
  const rawExtRef = sanitizeChatText(req.body?.externalRef || "", 64);
  const externalRef = rawExtRef || null;

  if (pgStore) {
    const hostRow = await pgStore.getHostByCode(code);
    if (!hostRow) return res.status(404).json({ error: "Host not found" });
    const idemKey = `adm_pay_${code}_${Date.now()}_${crypto.randomBytes(4).toString("hex")}`;
    const pRes = await pgStore.recordHostPayoutAdmin({
      hostCode: code,
      payoutType: "marked_paid",
      idempotencyKey: idemKey,
      adminActor: req.adminActor,
      externalRef,
      notes: note,
    });
    if (!pRes.ok) {
      return res.status(400).json({ error: pRes.error || "Unable to record payout." });
    }
    const liveHostSockId = hostSockets.get(code);
    const liveHostUser = liveHostSockId ? users.get(liveHostSockId) : null;
    if (liveHostUser) {
      liveHostUser.earnings = 0;
      io.to(liveHostSockId).emit("user:registered", {
        ...liveHostUser,
        hostSessionToken: undefined,
      });
    }
    return res.json({
      ok: true,
      host: {
        code: hostRow.code,
        displayName: hostRow.displayName,
        upiId: hostRow.upiId,
        totalEarned: pRes.totalEarned,
        totalPaid: pRes.totalPaid,
      },
      payout: {
        id: `pg_po_${pRes.payoutId}`,
        hostCode: code,
        hostName: hostRow.displayName,
        upiId: hostRow.upiId,
        amount: pRes.amount,
        note,
        settledBy: req.adminActor,
        settledAt: new Date().toISOString(),
      },
    });
  }

  ensurePaymentStores();
  const host = db.hosts[code];
  if (!host) return res.status(404).json({ error: "Host not found" });

  const earned = Number(Number(host.totalEarned || 0).toFixed(2));
  const paid = Number(Number(host.totalPaid || 0).toFixed(2));
  const unpaid = Number((earned - paid).toFixed(2));
  if (unpaid <= 0) {
    return res.status(400).json({ error: "No unpaid earnings to settle for this host." });
  }
  if (!host.upiId || !UPI_VPA_REGEX.test(String(host.upiId).trim())) {
    return res.status(400).json({ error: "Cannot record payout: Host has not added a valid UPI ID yet." });
  }
  host.totalPaid = earned;
  const payoutRecord = {
    id: `pay_out_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
    hostCode: code,
    hostName: host.displayName || code,
    upiId: host.upiId,
    amount: unpaid,
    note,
    settledBy: req.adminActor || "admin_pin_session",
    settledAt: new Date().toISOString(),
  };
  db.payouts.unshift(payoutRecord);
  if (db.payouts.length > 500) db.payouts.length = 500;

  appendAdminAuditLog("host_payout_settled", req.adminActor, code, `₹${unpaid.toFixed(2)} to ${host.upiId}`);
  saveDb(db);

  const liveHostSockId = hostSockets.get(code);
  const liveHostUser = liveHostSockId ? users.get(liveHostSockId) : null;
  if (liveHostUser) {
    liveHostUser.earnings = 0;
    io.to(liveHostSockId).emit("user:registered", {
      ...liveHostUser,
      hostSessionToken: undefined,
    });
  }
  const { hostPinHash, ...safeHost } = host;
  res.json({ ok: true, host: safeHost, payout: payoutRecord });
}));

app.use((err, _req, res, _next) => {
  console.error("[HTTP Error]", err?.message || err);
  if (res.headersSent) return;
  res.status(500).json({ error: "Internal server error." });
});

function getStableUserId(user) {
  if (!user) return "";
  if (user.role === "host" && user.hostCode) return `host:${user.hostCode}`;
  if (user.role === "caller" && user.callerKey) return `caller:${user.callerKey}`;
  return "";
}

async function isBlocked(userA, userB) {
  const idA = getStableUserId(userA);
  const idB = getStableUserId(userB);
  if (!idA || !idB) return false;
  if (pgStore) {
    return pgStore.isBlockedPair([idA], [idB]);
  }
  if (!db.blocks) return false;
  const listA = db.blocks[idA];
  const listB = db.blocks[idB];
  return Boolean((Array.isArray(listA) && listA.includes(idB)) || (Array.isArray(listB) && listB.includes(idA)));
}

async function addPersistentBlock(userA, userB) {
  const idA = getStableUserId(userA);
  const idB = getStableUserId(userB);
  if (!idA || !idB) return false;
  if (pgStore) {
    await pgStore.addBlocksBatch([[idA, idB]]);
    return true;
  }
  if (!db.blocks || typeof db.blocks !== "object") db.blocks = {};
  if (!Array.isArray(db.blocks[idA])) db.blocks[idA] = [];
  if (!db.blocks[idA].includes(idB)) {
    db.blocks[idA].push(idB);
  }
  return true;
}

function broadcastHosts() {
  const hosts = [];
  for (const user of users.values()) {
    if (user.role === "host" && user.online) {
      hosts.push({
        id: user.id,
        name: user.name,
        gender: user.gender,
        language: user.language,
        ratePerMin: user.ratePerMin,
        inCall: user.inCall,
      });
    }
  }
  io.emit("hosts:update", hosts);
}

function upsertLiveCallRecord(call, status, endedAt = null) {
  if (!Array.isArray(db.calls)) db.calls = [];
  const existing = db.calls.find((c) => c.id === call.id);
  const entry = {
    id: call.id,
    callerPhone: call.callerPhone || "",
    callerName: call.callerName || "Caller",
    hostName: call.hostName || "Host",
    hostCode: call.hostCode || "",
    ratePerMin: call.ratePerMin,
    status,
    durationSec: call.elapsedSec,
    totalCharged: call.totalCharged,
    hostEarned: call.hostEarned,
    startedAt: call.startedAtIso || existing?.startedAt || null,
    endedAt,
  };
  if (existing) {
    Object.assign(existing, entry);
  } else {
    db.calls.unshift(entry);
  }
}

function finishEndCall(call, callId, reason) {
  const caller = users.get(call.callerId);
  const host = users.get(call.hostId);

  if (caller) {
    caller.inCall = false;
    caller.currentCallId = null;
    io.to(caller.id).emit("call:ended", {
      callId,
      reason,
      durationSec: call.elapsedSec,
      totalCharged: call.totalCharged,
      balance: caller.balance,
    });
  }

  if (host) {
    host.inCall = false;
    host.currentCallId = null;
    io.to(host.id).emit("call:ended", {
      callId,
      reason,
      durationSec: call.elapsedSec,
      hostEarned: call.hostEarned,
      earnings: host.earnings,
    });
  }

  if (!pgStore && (call.elapsedSec > 0 || call.startedAtIso)) {
    upsertLiveCallRecord(call, reason, new Date().toISOString());
    saveDb(db);
  }

  broadcastHosts();
}

function endCall(callId, reason = "ended") {
  const call = activeCalls.get(callId);
  if (!call || call.ending) return call?.endPromise;
  call.ending = true;

  const stats = call.signalStats || { offers: 0, answers: 0, candidates: 0, dropped: 0 };
  if (reason === "media_timeout" || reason === "media_failed") {
    console.warn(
      `[Call] Ended ${callId} reason=${reason} hasTurn=${Boolean(call.hasTurn)} agora=${Boolean(call.usingAgora)} ` +
      `signals(o/a/c/d)=${stats.offers}/${stats.answers}/${stats.candidates}/${stats.dropped} ` +
      `mediaReady=${JSON.stringify(call.mediaReady || {})} ` +
      `callerDiag=${JSON.stringify((call.diag?.caller || []).slice(-4))} ` +
      `hostDiag=${JSON.stringify((call.diag?.host || []).slice(-4))}`
    );
  } else {
    console.log(`[Call] Ended ${callId} reason=${reason} sec=${call.elapsedSec} charged=₹${call.totalCharged}`);
  }

  clearInterval(call.timer);
  call.timer = null;
  if (call.ringTimer) {
    clearTimeout(call.ringTimer);
    call.ringTimer = null;
  }
  if (call.mediaConnectTimer) {
    clearTimeout(call.mediaConnectTimer);
    call.mediaConnectTimer = null;
  }
  activeCalls.delete(callId);
  call.status = reason;

  if (pgStore || call.tickPromise) {
    const done = (async () => {
      if (call.tickPromise) {
        try {
          await call.tickPromise;
        } catch {}
      }
      if (pgStore) {
        try {
          await pgStore.transitionCallStatus(callId, reason);
        } catch (err) {
          console.error("[PG] transitionCallStatus failed:", err.message);
        }
      }
      finishEndCall(call, callId, reason);
    })();
    call.endPromise = done;
    return done;
  }

  finishEndCall(call, callId, reason);
}

function startBilling(call) {
  if (call.timer) return;
  const tickSec = BILLING_INTERVAL_MS / 1000;
  call.tickInFlight = false;
  call.tickPromise = null;
  call.startedAtMs = Date.now();

  call.timer = setInterval(() => {
    if (call.ending || call.tickInFlight || !activeCalls.has(call.id) || call.status !== "active") {
      if (call.ending || !activeCalls.has(call.id) || call.status !== "active") clearInterval(call.timer);
      return;
    }
    call.tickInFlight = true;
    let pendingEndReason = null;
    let tickDone = false;
    const runTick = (async () => {
      try {
        const caller = users.get(call.callerId);
        const host = users.get(call.hostId);

        if (!caller || !host || !caller.callerKey || !host.hostCode) {
          pendingEndReason = "disconnected";
          return;
        }

        if (pgStore) {
          const nextSec = call.elapsedSec + tickSec;
          const tickRes = await pgStore.debitCallTick({
            phone: caller.callerKey,
            hostCode: host.hostCode,
            externalCallId: call.id,
            tickSeconds: tickSec,
            idempotencyKey: `${call.id}:sec:${nextSec}`,
          });
          if (!tickRes.ok) {
            caller.balance = tickRes.callerBalance;
            if (tickRes.reason === "insufficient_balance") {
              pendingEndReason = "insufficient_balance";
            } else if (tickRes.reason === "invalid_call_rate_or_commission" || tickRes.reason === "invalid_computed_charge") {
              pendingEndReason = "invalid_rate";
            } else {
              pendingEndReason = "disconnected";
            }
            return;
          }
          caller.balance = tickRes.callerBalance;
          host.earnings = tickRes.hostUnpaid;
          call.elapsedSec = nextSec;
          call.totalCharged = Number((call.totalCharged + tickRes.chargedAmount).toFixed(2));
          call.hostEarned = Number((call.hostEarned + tickRes.hostCut).toFixed(2));

          if (!call.ending) {
            io.to(caller.id).emit("call:tick", {
              elapsedSec: call.elapsedSec,
              totalCharged: call.totalCharged,
              balance: caller.balance,
            });
            io.to(host.id).emit("call:tick", {
              elapsedSec: call.elapsedSec,
              hostEarned: call.hostEarned,
              earnings: host.earnings,
            });
          }
          return;
        }

        // Cumulative billing prevents ₹1.67 * 6 = ₹10.02 drift over 60 seconds
        const newElapsedSec = call.elapsedSec + tickSec;
        const targetTotalCharged = Number(((call.ratePerMin * newElapsedSec) / 60).toFixed(2));
        const chargePerTick = Number((targetTotalCharged - call.totalCharged).toFixed(2));
        const targetHostEarned = Number((targetTotalCharged * HOST_SHARE).toFixed(2));
        const hostCut = Number((targetHostEarned - call.hostEarned).toFixed(2));

        if (!Number.isFinite(call.ratePerMin) || call.ratePerMin < 5 || chargePerTick <= 0) {
          pendingEndReason = "invalid_rate";
          return;
        }

        const debit = atomicDebitCaller(caller.callerKey, chargePerTick);
        if (!debit.ok) {
          caller.balance = debit.balance;
          pendingEndReason = "insufficient_balance";
          return;
        }

        caller.balance = debit.balance;
        const hostRecord = db.hosts[host.hostCode];
        if (hostRecord) {
          hostRecord.totalEarned = Number((Number(hostRecord.totalEarned || 0) + hostCut).toFixed(2));
          hostRecord.totalSeconds = Number(hostRecord.totalSeconds || 0) + tickSec;
          hostRecord.totalMinutes = Number((hostRecord.totalSeconds / 60).toFixed(2));
          host.earnings = Math.max(0, Number((hostRecord.totalEarned - Number(hostRecord.totalPaid || 0)).toFixed(2)));
        } else {
          host.earnings = Number((host.earnings + hostCut).toFixed(2));
        }

        call.elapsedSec = newElapsedSec;
        call.totalCharged = targetTotalCharged;
        call.hostEarned = targetHostEarned;
        upsertLiveCallRecord(call, "active", null);
        saveDb(db);

        if (!call.ending) {
          io.to(caller.id).emit("call:tick", {
            elapsedSec: call.elapsedSec,
            totalCharged: call.totalCharged,
            balance: caller.balance,
          });

          io.to(host.id).emit("call:tick", {
            elapsedSec: call.elapsedSec,
            hostEarned: call.hostEarned,
            earnings: host.earnings,
          });
        }
      } catch (err) {
        console.error("[Billing] Tick error:", err?.message || err);
        pendingEndReason = "disconnected";
      } finally {
        tickDone = true;
        call.tickInFlight = false;
        call.tickPromise = null;
        if (pendingEndReason && !call.ending) {
          endCall(call.id, pendingEndReason);
        }
      }
    })();
    if (!tickDone) {
      call.tickPromise = runTick;
    }
  }, BILLING_INTERVAL_MS);
}

io.on("connection", (socket) => {
  socket.on("user:register", safeSocket(socket, "register:error", async (payload) => {
    const role = payload.role === "host" ? "host" : "caller";

    if (role === "host") {
      const clientIp = String(socket.handshake.headers["x-forwarded-for"] || socket.handshake.address || "unknown").split(",")[0].trim();
      const now = Date.now();
      const code = String(payload.hostCode || "").trim().toUpperCase();
      const ipFailKey = `ip:${clientIp}`;
      const codeFailKey = code ? `code:${code}` : "";
      const ipFailRec = hostAuthFailures.get(ipFailKey);
      const codeFailRec = codeFailKey ? hostAuthFailures.get(codeFailKey) : null;
      if ((ipFailRec && ipFailRec.lockUntil > now) || (codeFailRec && codeFailRec.lockUntil > now)) {
        socket.emit("register:error", {
          message: "Too many failed host login attempts. Please wait 15 minutes.",
        });
        return;
      }

      const hostRecord = pgStore ? await pgStore.getHostByCode(code) : db.hosts[code];
      const hasStoredPinHash = Boolean(hostRecord && hostRecord.hostPinHash);
      if (hostRecord && !hasStoredPinHash) {
        securityMonitor.record({
          severity: "HIGH",
          category: "host_missing_pin_blocked",
          title: "Blocked login to host account missing PIN hash",
          summary: `Rejected host login for ${code} because no hostPinHash is configured.`,
          affectedSystem: "auth_host",
          accountAffected: true,
          actionTaken: "Rejected login cleanly",
          ipHash: hashIpForModeration(clientIp),
          targetRef: code.slice(0, 32),
        });
        socket.emit("register:error", {
          message: "Host PIN is not configured. Ask the KochiConnect Admin to set your 6+ character PIN.",
        });
        return;
      }

      const pinMatches = hasStoredPinHash && verifyHostPin(payload.hostPin, hostRecord.hostPinHash);

      if (!hostRecord || !pinMatches) {
        const ipFailures = (ipFailRec && ipFailRec.lockUntil > 0 && ipFailRec.lockUntil <= now ? 0 : ipFailRec?.failures || 0) + 1;
        const ipLockUntil = ipFailures >= ADMIN_MAX_FAILURES ? now + ADMIN_LOCKOUT_MS : 0;
        hostAuthFailures.set(ipFailKey, { failures: ipFailures, lockUntil: ipLockUntil });

        let codeLockUntil = 0;
        if (codeFailKey) {
          const codeFailures = (codeFailRec && codeFailRec.lockUntil > 0 && codeFailRec.lockUntil <= now ? 0 : codeFailRec?.failures || 0) + 1;
          codeLockUntil = codeFailures >= ADMIN_MAX_FAILURES ? now + ADMIN_LOCKOUT_MS : 0;
          hostAuthFailures.set(codeFailKey, { failures: codeFailures, lockUntil: codeLockUntil });
        }

        const lockUntil = Math.max(ipLockUntil, codeLockUntil);
        securityMonitor.record({
          severity: lockUntil ? "HIGH" : "MEDIUM",
          category: lockUntil ? "host_login_lockout" : "host_login_failed",
          title: lockUntil ? "Host login locked out after brute-force attempts" : "Failed host login attempt",
          summary: lockUntil
            ? "Host authentication locked out after repeated failed attempts (IP/Code)."
            : "Failed host invite code or PIN attempt.",
          affectedSystem: "auth_host",
          accountAffected: true,
          actionTaken: lockUntil ? "Locked out for 15 minutes" : "Rejected host login",
          ipHash: hashIpForModeration(clientIp),
          targetRef: String(code || "unknown").slice(0, 32),
        });
        socket.emit("register:error", {
          message: lockUntil
            ? "Too many failed host login attempts. Locked for 15 minutes."
            : !hostRecord
              ? "Invalid Host Invite Code. Ask the KochiConnect Admin for your code."
              : "Invalid Host PIN for this Invite Code.",
        });
        return;
      }
      hostAuthFailures.delete(ipFailKey);
      if (codeFailKey) hostAuthFailures.delete(codeFailKey);

      const hostStatus = String(hostRecord.status || "approved").toLowerCase();
      if (hostStatus !== "approved") {
        const statusMsgs = {
          pending: "Your Host account is pending Admin approval.",
          suspended: "Your Host account is suspended by Admin.",
          rejected: "Your Host application was rejected by Admin.",
        };
        socket.emit("register:error", {
          message: statusMsgs[hostStatus] || "Host account is not active.",
        });
        return;
      }

      const existingHostSockId = hostSockets.get(code);
      if (existingHostSockId && existingHostSockId !== socket.id) {
        const existingHostUser = users.get(existingHostSockId);
        const existingSocket = io.sockets.sockets.get(existingHostSockId);
        if (existingHostUser?.currentCallId) {
          socket.emit("register:error", {
            message: "This host account is already in an active call on another tab or device.",
          });
          return;
        }
        if (existingSocket) {
          existingSocket.emit("session:replaced", {
            message: "You signed in as Host from another tab or device.",
          });
          users.delete(existingHostSockId);
          existingSocket.disconnect(true);
        }
      }

      if (!Number.isFinite(Number(hostRecord.ratePerMin)) || Number(hostRecord.ratePerMin) < 5) {
        socket.emit("register:error", {
          message: "Host rate configuration is invalid.",
        });
        return;
      }

      const hostSessionToken = crypto.randomBytes(24).toString("hex");
      socket.data.role = "host";
      socket.data.hostCode = code;
      socket.data.hostSessionToken = hostSessionToken;

      const user = {
        id: socket.id,
        hostCode: code,
        hostSessionToken,
        name: hostRecord.displayName,
        role: "host",
        gender: hostRecord.gender,
        language: hostRecord.language,
        ratePerMin: hostRecord.ratePerMin,
        upiId: hostRecord.upiId || "",
        online: true,
        inCall: false,
        currentCallId: null,
        balance: 0,
        earnings: Math.max(0, Number((Number(hostRecord.totalEarned || 0) - Number(hostRecord.totalPaid || 0)).toFixed(2))),
      };

      const hostSupportToken = issueHostSupportToken(code, hostRecord.displayName);
      hostSockets.set(code, socket.id);
      users.set(socket.id, user);
      socket.emit("user:registered", {
        ...user,
        hostSessionToken: undefined,
        hostSupportToken,
      });
      broadcastHosts();
      return;
    }

    const phone = normalizePhone(payload.phone);
    const sessionToken = String(payload.sessionToken || "");
    const callerRecord = await verifyCallerCredentials(phone, sessionToken);
    if (!callerRecord) {
      socket.emit("register:error", {
        message: "Please verify your 10-digit mobile number with OTP first.",
      });
      return;
    }

    const prevCallerSockId = callerSockets.get(phone);
    if (prevCallerSockId && prevCallerSockId !== socket.id) {
      const prevCallerUser = users.get(prevCallerSockId);
      const prevCallerSocket = io.sockets.sockets.get(prevCallerSockId);
      if (prevCallerUser?.currentCallId || isPhoneInActiveCall(phone)) {
        socket.emit("register:error", {
          message: "You already have an active call in another tab or device.",
        });
        return;
      }
      if (prevCallerSocket) {
        prevCallerSocket.emit("session:replaced", {
          message: "Your KochiConnect session was opened in a newer tab or device.",
        });
        users.delete(prevCallerSockId);
        prevCallerSocket.disconnect(true);
      }
    }

    socket.data.role = "caller";
    socket.data.callerKey = phone;

    const user = {
      id: socket.id,
      callerKey: phone,
      phone,
      name: callerRecord.name,
      role: "caller",
      gender: payload.gender || "Any",
      language: payload.language || "Malayalam / English",
      ratePerMin: 0,
      online: true,
      inCall: false,
      currentCallId: null,
      balance: Math.max(0, Number(callerRecord.balance || 0)),
      earnings: 0,
    };

    callerSockets.set(phone, socket.id);
    users.set(socket.id, user);
    socket.emit("user:registered", user);
    broadcastHosts();
  }));

  socket.on("host:update_upi", safeSocket(socket, "host:upi_error", async (payload = {}) => {
    const user = users.get(socket.id);
    if (
      !user ||
      user.role !== "host" ||
      !user.hostCode ||
      user.hostCode !== socket.data.hostCode ||
      !timingSafeEqualStr(user.hostSessionToken, socket.data.hostSessionToken)
    ) {
      socket.emit("host:upi_error", { message: "Unauthorized host session." });
      return;
    }
    const cleanUpi = String(payload.upiId || "").trim().slice(0, 80);
    if (!UPI_VPA_REGEX.test(cleanUpi)) {
      socket.emit("host:upi_error", { message: "Enter a valid UPI ID (e.g. name@okaxis)." });
      return;
    }
    if (pgStore) {
      await pgStore.updateHostUpi(user.hostCode, cleanUpi);
    } else {
      db.hosts[user.hostCode].upiId = cleanUpi;
      db.hosts[user.hostCode].upiUpdatedAt = new Date().toISOString();
      saveDb(db);
    }
    user.upiId = cleanUpi;
    socket.emit("host:upi_saved", { upiId: cleanUpi });
  }));

  socket.on("wallet:topup", safeSocket(socket, "call:error", async ({ amount }) => {
    if (IS_PRODUCTION || isRazorpayEnabled()) {
      if (IS_PRODUCTION) {
        securityMonitor.record({
          severity: "HIGH",
          category: "prod_demo_topup_blocked",
          title: "Blocked unauthorized wallet:topup attempt in production",
          summary: "Rejected demo wallet:topup socket request while running in production mode.",
          affectedSystem: "payments_wallet",
          accountAffected: true,
          actionTaken: "Blocked wallet:topup with error",
          targetRef: socket.id,
        });
      }
      socket.emit("call:error", {
        message: isRazorpayEnabled()
          ? "Use UPI Checkout to top up your wallet."
          : "Wallet top-ups are disabled until live payment checkout is active.",
      });
      return;
    }
    const user = users.get(socket.id);
    if (!user || user.role !== "caller" || !user.callerKey || user.callerKey !== socket.data.callerKey) return;
    const validAmount = Number(amount);
    if (!ALLOWED_TOPUP_PACKS.has(validAmount)) return;

    if (pgStore) {
      const idemKey = `demo_${user.callerKey}_${Date.now()}_${crypto.randomBytes(4).toString("hex")}`;
      const creditRes = await pgStore.creditDemoTopup({ phone: user.callerKey, amount: validAmount, idempotencyKey: idemKey });
      if (!creditRes.ok) return;
      user.balance = creditRes.balance;
      socket.emit("wallet:updated", { balance: user.balance });
      return;
    }

    const creditRes = atomicCreditCaller(user.callerKey, validAmount);
    if (!creditRes.ok) return;
    user.balance = creditRes.balance;
    saveDb(db);
    socket.emit("wallet:updated", { balance: user.balance });
  }));

  socket.on("host:toggle", ({ online }) => {
    const user = users.get(socket.id);
    if (!user || user.role !== "host") return;
    if (
      !user.hostSessionToken ||
      !socket.data.hostSessionToken ||
      !timingSafeEqualStr(user.hostSessionToken, socket.data.hostSessionToken)
    ) {
      securityMonitor.record({
        severity: "HIGH",
        category: "unauthorized_host_toggle",
        title: "Unauthorized host toggle blocked",
        summary: "Host online toggle attempted without matching host session token.",
        affectedSystem: "realtime_socket",
        accountAffected: true,
        actionTaken: "Rejected host:toggle",
        targetRef: user.hostCode || "host",
      });
      socket.emit("call:error", { message: "Host session verification failed. Please sign in again." });
      return;
    }
    user.online = Boolean(online);
    socket.emit("user:registered", {
      ...user,
      hostSessionToken: undefined,
    });
    broadcastHosts();
  });

  socket.on("host:get_history", safeSocket(socket, "call:error", async () => {
    const user = users.get(socket.id);
    if (
      !user ||
      user.role !== "host" ||
      !user.hostCode ||
      user.hostCode !== socket.data.hostCode ||
      !user.hostSessionToken ||
      !socket.data.hostSessionToken ||
      !timingSafeEqualStr(user.hostSessionToken, socket.data.hostSessionToken)
    ) {
      socket.emit("call:error", { message: "Host session verification failed." });
      return;
    }
    if (pgStore) {
      const data = await pgStore.getHostMyData(user.hostCode);
      socket.emit("host:history", {
        calls: data?.calls || [],
        payouts: data?.payouts || [],
      });
      return;
    }
    const calls = (db.calls || [])
      .filter((c) => c.hostCode === user.hostCode)
      .slice(-30)
      .reverse()
      .map((c) => ({
        id: c.id,
        callerName: c.callerName || "Caller",
        durationSeconds: Number(c.durationSec ?? c.durationSeconds ?? 0),
        hostEarned: Number(c.hostEarned || 0),
        status: c.status,
        endedAt: c.endedAt || c.createdAt,
      }));
    const payouts = (db.payouts || [])
      .filter((p) => p.hostCode === user.hostCode)
      .slice(-20)
      .reverse()
      .map((p) => ({
        id: p.id,
        amount: Number(p.amount || 0),
        reference: p.reference || p.note || "",
        createdAt: p.createdAt,
      }));
    socket.emit("host:history", { calls, payouts });
  }));

  socket.on("call:request", safeSocket(socket, "call:error", async ({ hostId, genderFilter } = {}) => {
    const reqLimit = checkRateLimit(socketRateLimits, `${socket.id}:call_req`, 10, 60 * 1000);
    if (!reqLimit.allowed) {
      socket.emit("call:error", { message: "Too many call requests. Please wait a moment." });
      return;
    }
    const caller = users.get(socket.id);
    if (!caller) {
      console.warn(`[Call:request] rejected reason=not_registered sock=${socket.id.slice(0, 8)}`);
      socket.emit("call:error", {
        code: "session_not_registered",
        message: "Reconnecting your session — please wait a second and tap Call again.",
      });
      return;
    }
    if (caller.role !== "caller") {
      console.warn(`[Call:request] rejected reason=invalid_role sock=${socket.id.slice(0, 8)}`);
      socket.emit("call:error", {
        code: "invalid_role",
        message: "Only callers can place outgoing calls.",
      });
      return;
    }
    if (caller.inCall) {
      console.warn(`[Call:request] rejected reason=already_in_call sock=${socket.id.slice(0, 8)}`);
      socket.emit("call:error", {
        code: "already_in_call",
        message: "You already have an active call in progress.",
      });
      return;
    }
    if (await isSafetyRestricted(socket)) {
      socket.emit("call:error", { message: "Your account is temporarily restricted due to safety reports." });
      return;
    }

    let targetHost = null;

    if (hostId) {
      const candidate = users.get(hostId);
      if (candidate && candidate.role === "host" && candidate.online && !candidate.inCall && !(await isBlocked(caller, candidate))) {
        targetHost = candidate;
      }
    } else {
      // Random available host matching optional gender filter
      const available = [];
      for (const u of users.values()) {
        if (u.role === "host" && u.online && !u.inCall && !(await isBlocked(caller, u))) {
          if (!genderFilter || genderFilter === "Any" || u.gender === genderFilter) {
            available.push(u);
          }
        }
      }
      if (available.length > 0) {
        targetHost = available[Math.floor(Math.random() * available.length)];
      }
    }

    if (!targetHost) {
      console.warn(`[Call:request] rejected reason=no_matching_host sock=${socket.id.slice(0, 8)} targeted=${Boolean(hostId)}`);
      socket.emit("call:error", { code: "host_unavailable", message: "No matching hosts are available right now." });
      return;
    }

    if (isPhoneInActiveCall(caller.callerKey)) {
      socket.emit("call:error", { message: "You already have an active call in progress." });
      return;
    }
    const callId = `call_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
    let hostRate = Number(targetHost.ratePerMin);
    if (pgStore) {
      const created = await pgStore.createCall({
        externalCallId: callId,
        callerPhone: caller.callerKey,
        hostCode: targetHost.hostCode,
        minTickSec: BILLING_INTERVAL_MS / 1000,
      });
      if (!created.ok) {
        socket.emit("call:error", {
          message: /insufficient/i.test(created.error || "")
            ? "Insufficient wallet balance. Please add coins."
            : (created.error || "Unable to start call."),
        });
        return;
      }
      hostRate = created.ratePerMin;
    } else {
      const callerRecord = db.callers[caller.callerKey];
      const currentBal = Math.max(0, Number(callerRecord?.balance || 0));
      caller.balance = currentBal;
      if (!Number.isFinite(hostRate) || hostRate < 5) {
        socket.emit("call:error", { message: "Invalid host rate." });
        return;
      }
      const minNeeded = Number(((hostRate / 60) * (BILLING_INTERVAL_MS / 1000)).toFixed(2));
      if (currentBal < minNeeded || currentBal <= 0) {
        socket.emit("call:error", { message: "Insufficient wallet balance. Please add coins." });
        return;
      }
    }
    const call = {
      id: callId,
      callerId: caller.id,
      callerPhone: caller.callerKey,
      callerName: caller.name,
      hostId: targetHost.id,
      hostCode: targetHost.hostCode,
      hostName: targetHost.name,
      ratePerMin: hostRate,
      elapsedSec: 0,
      totalCharged: 0,
      hostEarned: 0,
      startedAtIso: null,
      status: "ringing",
      timer: null,
      ringTimer: null,
      diag: { caller: [], host: [] },
      signalStats: { offers: 0, answers: 0, candidates: 0, dropped: 0 },
    };
    console.log(`[Call] Request ${callId} caller=***${String(caller.callerKey).slice(-4)} host=${targetHost.hostCode} rate=₹${hostRate}/min`);

    call.ringTimer = setTimeout(() => {
      const pendingCall = activeCalls.get(callId);
      if (pendingCall && pendingCall.status === "ringing") {
        endCall(callId, "no_answer");
      }
    }, RING_TIMEOUT_MS);

    activeCalls.set(callId, call);
    caller.inCall = true;
    caller.currentCallId = callId;
    targetHost.inCall = true;
    targetHost.currentCallId = callId;
    broadcastHosts();

    socket.emit("call:ringing", {
      callId,
      peerName: targetHost.name,
      ratePerMin: targetHost.ratePerMin,
    });

    io.to(targetHost.id).emit("call:incoming", {
      callId,
      callerName: caller.name,
      ratePerMin: targetHost.ratePerMin,
    });
  }));

  socket.on("call:accept", safeSocket(socket, "call:error", async ({ callId }) => {
    const call = activeCalls.get(callId);
    if (!call || call.hostId !== socket.id || call.status !== "ringing") return;
    const hostUser = users.get(socket.id);
    if (
      !hostUser ||
      hostUser.role !== "host" ||
      hostUser.hostCode !== call.hostCode ||
      !hostUser.hostSessionToken ||
      !socket.data.hostSessionToken ||
      !timingSafeEqualStr(hostUser.hostSessionToken, socket.data.hostSessionToken)
    ) {
      securityMonitor.record({
        severity: "HIGH",
        category: "unauthorized_call_accept",
        title: "Unauthorized call acceptance blocked",
        summary: "Call accept blocked due to missing or mismatched host session token.",
        affectedSystem: "realtime_call",
        accountAffected: true,
        actionTaken: "Rejected call:accept",
        targetRef: call.hostCode || String(callId),
      });
      socket.emit("call:error", { message: "Host session verification failed. Please sign in again." });
      return;
    }

    if (call.ringTimer) {
      clearTimeout(call.ringTimer);
      call.ringTimer = null;
    }
    if (pgStore) {
      const tr = await pgStore.transitionCallStatus(callId, "connecting");
      if (!tr.ok) return;
    }
    call.status = "connecting";
    call.acceptedAtMs = Date.now();
    call.mediaReady = { caller: false, host: false };
    call.billingStarted = false;

    const caller = users.get(call.callerId);
    const host = users.get(call.hostId);
    const iceServers = await getDynamicIceServers();
    const hasTurn = iceServers.some((s) => String(s.urls).includes("turn:") || String(s.urls).includes("turns:"));

    let callerAgora = null;
    let hostAgora = null;
    try {
      callerAgora = buildAgoraConfig(callId, 1);
      hostAgora = buildAgoraConfig(callId, 2);
    } catch (err) {
      console.error("[Agora] Token generation failed, falling back to WebRTC:", err.message);
      callerAgora = null;
      hostAgora = null;
    }

    call.usingAgora = Boolean(callerAgora && hostAgora);
    call.hasTurn = hasTurn;
    console.log(`[Call] Accepted ${callId} agora=${call.usingAgora} iceServers=${iceServers.length} hasTurn=${hasTurn}`);

    call.mediaConnectTimer = setTimeout(() => {
      const pendingCall = activeCalls.get(callId);
      if (pendingCall && pendingCall.status === "connecting" && !pendingCall.billingStarted) {
        endCall(callId, "media_timeout");
      }
    }, MEDIA_CONNECT_TIMEOUT_MS);

    io.to(call.callerId).emit("call:started", {
      callId,
      role: "caller",
      peerId: call.hostId,
      peerName: host?.name || "Host",
      ratePerMin: call.ratePerMin,
      agora: callerAgora,
      iceServers,
    });

    io.to(call.hostId).emit("call:started", {
      callId,
      role: "host",
      peerId: call.callerId,
      peerName: caller?.name || "Caller",
      ratePerMin: call.ratePerMin,
      agora: hostAgora,
      iceServers,
    });
  }));

  socket.on("call:media_ready", safeSocket(socket, "call:error", async ({ callId, transport, hasMic } = {}) => {
    const mLimit = checkRateLimit(socketRateLimits, `${socket.id}:media_ready`, 10, 60 * 1000);
    if (!mLimit.allowed) return;
    const call = activeCalls.get(callId);
    if (!call || (call.status !== "connecting" && call.status !== "active")) return;
    if (socket.id !== call.callerId && socket.id !== call.hostId) return;

    const side = socket.id === call.callerId ? "caller" : "host";
    if (socket.id === call.callerId) call.mediaReady.caller = true;
    if (socket.id === call.hostId) call.mediaReady.host = true;
    console.log(`[Call] MediaReady ${callId} side=${side} transport=${sanitizeChatText(transport || "unknown", 20)} hasMic=${Boolean(hasMic)}`);

    io.to(call.callerId).emit("call:media_status", {
      callId,
      callerReady: call.mediaReady.caller,
      hostReady: call.mediaReady.host,
      billingActive: call.billingStarted,
    });
    io.to(call.hostId).emit("call:media_status", {
      callId,
      callerReady: call.mediaReady.caller,
      hostReady: call.mediaReady.host,
      billingActive: call.billingStarted,
    });

    if (call.mediaReady.caller && call.mediaReady.host && !call.billingStarted && call.status === "connecting") {
      if (pgStore) {
        const callerUser = users.get(call.callerId);
        const currentBal = await pgStore.getWalletBalance(call.callerPhone);
        if (callerUser) callerUser.balance = currentBal;
        const minNeeded = Number(((call.ratePerMin / 60) * (BILLING_INTERVAL_MS / 1000)).toFixed(2));
        if (currentBal < minNeeded || currentBal <= 0) {
          endCall(callId, "insufficient_balance");
          return;
        }
        const trActive = await pgStore.transitionCallStatus(callId, "active");
        if (!trActive.ok) {
          endCall(callId, "media_failed");
          return;
        }
      } else {
        const callerRecord = db.callers[call.callerPhone];
        const currentBal = Math.max(0, Number(callerRecord?.balance || 0));
        const minNeeded = Number(((call.ratePerMin / 60) * (BILLING_INTERVAL_MS / 1000)).toFixed(2));
        if (currentBal < minNeeded || currentBal <= 0) {
          endCall(callId, "insufficient_balance");
          return;
        }
      }

      if (call.mediaConnectTimer) {
        clearTimeout(call.mediaConnectTimer);
        call.mediaConnectTimer = null;
      }
      call.status = "active";
      call.billingStarted = true;
      const billingStartedAtMs = Date.now();
      call.startedAtIso = new Date(billingStartedAtMs).toISOString();
      if (!pgStore) {
        upsertLiveCallRecord(call, "active", null);
        saveDb(db);
      }

      const livePayload = {
        callId,
        billingStarted: true,
        billingStartedAtMs,
        serverNowMs: Date.now(),
      };
      io.to(call.callerId).emit("call:audio_live", livePayload);
      io.to(call.hostId).emit("call:audio_live", livePayload);
      console.log(`[Call] AudioLive ${callId} billing started`);
      startBilling(call);
    }
  }));

  socket.on("call:media_failed", ({ callId, reason } = {}) => {
    const fLimit = checkRateLimit(socketRateLimits, `${socket.id}:media_fail`, 5, 60 * 1000);
    if (!fLimit.allowed) return;
    const call = activeCalls.get(callId);
    if (!call) return;
    if (socket.id !== call.callerId && socket.id !== call.hostId) return;
    const side = socket.id === call.callerId ? "caller" : "host";
    console.warn(`[Call] MediaFailed ${callId} from=${side} detail=${sanitizeChatText(reason || "unspecified", 120)}`);
    endCall(callId, "media_failed");
  });

  socket.on("call:diag", ({ callId, step, ice, conn, detail } = {}) => {
    const dLimit = checkRateLimit(socketRateLimits, `${socket.id}:call_diag`, 30, 15 * 1000);
    if (!dLimit.allowed) return;
    const call = activeCalls.get(callId);
    if (!call || (call.status !== "connecting" && call.status !== "active")) return;
    if (socket.id !== call.callerId && socket.id !== call.hostId) return;
    const side = socket.id === call.callerId ? "caller" : "host";
    const entry = `${sanitizeChatText(step, 32)}|ice=${sanitizeChatText(ice, 20)}|conn=${sanitizeChatText(conn, 20)}|${sanitizeChatText(detail, 80)}`;
    if (!call.diag) call.diag = { caller: [], host: [] };
    call.diag[side].push(entry);
    if (call.diag[side].length > 8) call.diag[side].shift();
    console.log(`[CallDiag ${callId} ${side}] ${entry}`);
  });

  socket.on("agora:renew_token", ({ callId } = {}) => {
    const rLimit = checkRateLimit(socketRateLimits, `${socket.id}:agora_renew`, 5, 60 * 1000);
    if (!rLimit.allowed) return;
    const call = activeCalls.get(callId);
    if (!call || (call.status !== "connecting" && call.status !== "active")) return;
    if (socket.id !== call.callerId && socket.id !== call.hostId) return;
    const uid = socket.id === call.callerId ? 1 : 2;
    try {
      const cfg = buildAgoraConfig(callId, uid);
      if (!cfg) {
        socket.emit("call:error", { message: "Agora is not enabled on this server." });
        return;
      }
      socket.emit("agora:token_renewed", { callId, token: cfg.token, expiresInSec: cfg.expiresInSec });
    } catch (err) {
      console.error("[Agora] Token renewal error:", err.message);
      socket.emit("call:error", { message: "Could not renew audio token." });
    }
  });

  socket.on("call:reject", ({ callId }) => {
    const call = activeCalls.get(callId);
    if (!call) return;
    if (socket.id !== call.callerId && socket.id !== call.hostId) {
      securityMonitor.record({
        severity: "HIGH",
        category: "unauthorized_call_action",
        title: "Unauthorized call reject blocked",
        summary: "Unauthorized socket attempted call:reject on another user's call.",
        affectedSystem: "realtime_call",
        actionTaken: "Rejected call:reject",
        targetRef: String(callId),
      });
      socket.emit("call:error", { message: "Unauthorized call action." });
      return;
    }
    if (call.status !== "ringing") return;
    endCall(callId, "rejected");
  });

  socket.on("call:end", ({ callId }) => {
    const call = activeCalls.get(callId);
    if (!call) return;
    if (socket.id !== call.callerId && socket.id !== call.hostId) return;
    endCall(callId, "ended_by_user");
  });

  socket.on("call:report", safeSocket(socket, "call:error", async ({ callId, reason, blockUser }) => {
    const repLimit = checkRateLimit(socketRateLimits, `${socket.id}:report`, 5, 10 * 60 * 1000);
    if (!repLimit.allowed) {
      socket.emit("call:error", { message: "Too many reports submitted. Please wait." });
      return;
    }
    const call = activeCalls.get(callId);
    const reporter = users.get(socket.id);
    if (!call || !reporter) return;
    if (socket.id !== call.callerId && socket.id !== call.hostId) return;

    const peerId = socket.id === call.callerId ? call.hostId : call.callerId;
    const peer = users.get(peerId);
    const peerSocket = io.sockets.sockets.get(peerId);

    await recordAbuseReport({
      source: "voice_call",
      reporterSocket: socket,
      reportedSocket: peerSocket,
      reporterName: reporter.name,
      reportedName: peer?.name || "Unknown",
      callId,
      reason,
    });

    if (blockUser && peer) {
      await addPersistentBlock(reporter, peer);
    }
    if (!pgStore) saveDb(db);

    socket.emit("safety:reported", {
      message: blockUser ? "User reported and blocked." : "Report submitted to Connect Kochi safety team.",
    });
    endCall(callId, blockUser ? "blocked" : "reported");
  }));

  // WebRTC signaling relay (strictly scoped to active/connecting participants + rate/size validated)
  socket.on("webrtc:signal", (payload = {}) => {
    const sender = users.get(socket.id);
    const call = sender?.currentCallId ? activeCalls.get(sender.currentCallId) : null;
    if (!call || (call.status !== "connecting" && call.status !== "active")) return;
    if (socket.id !== call.callerId && socket.id !== call.hostId) return;
    const expectedPeerId = socket.id === call.callerId ? call.hostId : call.callerId;
    if (!payload || typeof payload !== "object" || payload.to !== expectedPeerId) {
      if (payload && typeof payload === "object" && payload.to) {
        securityMonitor.record({
          severity: "HIGH",
          category: "webrtc_signal_spoof_attempt",
          title: "WebRTC signaling spoof attempt blocked",
          summary: "Blocked WebRTC signal targeting non-participant peer.",
          affectedSystem: "realtime_audio",
          actionTaken: "Signal dropped",
          targetRef: String(payload.to).slice(0, 64),
        });
      }
      return;
    }

    const sigLimit = checkRateLimit(socketRateLimits, `${socket.id}:webrtc_sig`, 80, 10 * 1000);
    if (!sigLimit.allowed) {
      if (call.signalStats) call.signalStats.dropped += 1;
      console.warn(`[WebRTC] Signal rate-limited call=${call.id} from=${socket.id}`);
      socket.emit("call:error", { message: "Signaling rate limit exceeded." });
      return;
    }

    const sig = payload.signal;
    if (!sig || typeof sig !== "object" || Array.isArray(sig)) {
      if (call.signalStats) call.signalStats.dropped += 1;
      return;
    }
    try {
      if (JSON.stringify(sig).length > 16384) {
        if (call.signalStats) call.signalStats.dropped += 1;
        return;
      }
    } catch {
      return;
    }

    const safeSignal = {};
    if (sig.sdp !== undefined) {
      if (!sig.sdp || typeof sig.sdp !== "object" || typeof sig.sdp.sdp !== "string") return;
      if (!["offer", "answer", "pranswer", "rollback"].includes(sig.sdp.type)) return;
      if (sig.sdp.sdp.length > 12000) return;
      safeSignal.sdp = { type: sig.sdp.type, sdp: sig.sdp.sdp };
    }
    if (sig.candidate !== undefined) {
      if (!sig.candidate || typeof sig.candidate !== "object" || typeof sig.candidate.candidate !== "string") return;
      if (sig.candidate.candidate.length > 1024) return;
      const cleanCand = { candidate: sig.candidate.candidate };
      if (sig.candidate.sdpMid !== undefined && sig.candidate.sdpMid !== null) {
        if (typeof sig.candidate.sdpMid !== "string" || sig.candidate.sdpMid.length > 64) return;
        cleanCand.sdpMid = sig.candidate.sdpMid;
      }
      if (sig.candidate.sdpMLineIndex !== undefined && sig.candidate.sdpMLineIndex !== null) {
        if (!Number.isInteger(sig.candidate.sdpMLineIndex) || sig.candidate.sdpMLineIndex < 0 || sig.candidate.sdpMLineIndex > 16) return;
        cleanCand.sdpMLineIndex = sig.candidate.sdpMLineIndex;
      }
      if (sig.candidate.usernameFragment !== undefined && sig.candidate.usernameFragment !== null) {
        if (typeof sig.candidate.usernameFragment !== "string" || sig.candidate.usernameFragment.length > 128) return;
        cleanCand.usernameFragment = sig.candidate.usernameFragment;
      }
      safeSignal.candidate = cleanCand;
    }
    if (!safeSignal.sdp && !safeSignal.candidate) return;
    if (call.signalStats) {
      if (safeSignal.sdp?.type === "offer") {
        call.signalStats.offers += 1;
        console.log(`[WebRTC] Relay offer #${call.signalStats.offers} call=${call.id}`);
      } else if (safeSignal.sdp?.type === "answer") {
        call.signalStats.answers += 1;
        console.log(`[WebRTC] Relay answer #${call.signalStats.answers} call=${call.id}`);
      } else if (safeSignal.candidate) {
        call.signalStats.candidates += 1;
      }
    }
    io.to(expectedPeerId).emit("webrtc:signal", { from: socket.id, signal: safeSignal });
  });

  // In-call text chat
  socket.on("chat:message", ({ callId, text } = {}) => {
    const chatLimit = checkRateLimit(socketRateLimits, `${socket.id}:chat`, 30, 60 * 1000);
    if (!chatLimit.allowed) return;
    const call = activeCalls.get(callId);
    const sender = users.get(socket.id);
    if (!call || !sender || !text) return;
    if (socket.id !== call.callerId && socket.id !== call.hostId) return;

    const cleanText = sanitizeChatText(text, 500);
    if (!cleanText) return;
    const modCheck = moderateMessageContent(cleanText);
    if (!modCheck.ok) {
      socket.emit("call:error", { message: modCheck.warning });
      return;
    }

    const payload = {
      callId,
      senderId: socket.id,
      senderName: sender.name,
      text: cleanText,
      timestamp: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
    };

    io.to(call.callerId).emit("chat:message", payload);
    io.to(call.hostId).emit("chat:message", payload);
  });

  // Bind verified server-signed anonymous token post-connection (locks against mid-socket identity rotation)
  socket.on("stranger:bind", ({ token } = {}) => {
    const currentVerified = verifySignedAnonToken(socket.data.strangerToken || socket.handshake?.auth?.strangerToken);
    const nextVerified = verifySignedAnonToken(token);
    if (!nextVerified) {
      securityMonitor.record({
        severity: "MEDIUM",
        category: "forged_stranger_token",
        title: "Forged anonymous stranger token rejected",
        summary: "Rejected invalid or forged anonymous stranger token.",
        affectedSystem: "stranger_chat",
        actionTaken: "Rejected token bind",
        targetRef: "stranger:bind",
      });
      socket.emit("call:error", { message: "Invalid anonymous session token." });
      return;
    }
    if (currentVerified && currentVerified !== nextVerified) {
      securityMonitor.record({
        severity: "MEDIUM",
        category: "stranger_identity_switch_attempt",
        title: "Stranger identity switch attempt blocked",
        summary: "Blocked attempt to switch anonymous stranger identity mid-session.",
        affectedSystem: "stranger_chat",
        actionTaken: "Rejected identity switch",
        targetRef: "stranger:bind",
      });
      socket.emit("call:error", { message: "Cannot switch anonymous identity mid-session." });
      return;
    }
    socket.data.strangerToken = String(token).trim();
  });

  // Anonymous Stranger-to-Stranger Text Chat (no name, phone, or gender shared; block/report enforced)
  socket.on("stranger:find", safeSocket(socket, "call:error", async () => {
    const restriction = await isSafetyRestricted(socket);
    if (restriction) {
      const expStr = restriction.restrictedUntil ? new Date(restriction.restrictedUntil).toLocaleString() : "later";
      socket.emit("call:error", {
        message: `Stranger Chat restricted until ${expStr} (${restriction.reason || "Safety policy"}).`,
      });
      return;
    }
    const clientIp = getSocketIp(socket);
    const sLimit = checkRateLimit(socketRateLimits, `${socket.id}:sfind`, 15, 60 * 1000);
    const ipFindLimit = checkRateLimit(ipRateLimits, `${clientIp}:sfind`, 40, 60 * 1000);
    if (!sLimit.allowed || !ipFindLimit.allowed) {
      socket.emit("call:error", { message: "Slow down a bit before searching again." });
      return;
    }

    leaveStrangerChat(socket.id, true);

    // Prune dead queue entries and prevent one IP from flooding queue with ghost sockets
    strangerQueue = strangerQueue.filter((id) => {
      const s = io.sockets.sockets.get(id);
      return Boolean(s && !strangerPairs.has(id));
    });
    const activeFromSameIp = strangerQueue.filter((id) => getSocketIp(io.sockets.sockets.get(id)) === clientIp).length;
    if (activeFromSameIp >= 6) {
      socket.emit("call:error", { message: "Too many concurrent Stranger Chat tabs from this network." });
      return;
    }

    let partnerId = null;
    for (const id of strangerQueue) {
      if (id === socket.id) continue;
      const candidate = io.sockets.sockets.get(id);
      if (!candidate || strangerPairs.has(id)) continue;
      if (!(await isStrangerBlocked(socket, candidate))) {
        partnerId = id;
        break;
      }
    }

    if (partnerId) {
      strangerQueue = strangerQueue.filter((id) => id !== partnerId && id !== socket.id);
      strangerPairs.set(socket.id, partnerId);
      strangerPairs.set(partnerId, socket.id);
      io.to(socket.id).emit("stranger:matched");
      io.to(partnerId).emit("stranger:matched");
    } else {
      if (!strangerQueue.includes(socket.id)) strangerQueue.push(socket.id);
      socket.emit("stranger:waiting");
    }
  }));

  socket.on("stranger:ai_start", () => {
    leaveStrangerChat(socket.id, true);
    strangerPairs.set(socket.id, "AI_BUDDY");
    socket.emit("stranger:matched", { isAiBuddy: true });
    const timestamp = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    setTimeout(() => {
      if (strangerPairs.get(socket.id) === "AI_BUDDY") {
        socket.emit("stranger:msg", {
          self: false,
          isAiBuddy: true,
          text: "Hai! I'm Kochi AI Buddy (Free Bot) 🤖♥ Real strangers are quiet right now, so let's chat! Sugamalle?",
          timestamp,
        });
      }
    }, 600);
  });

  socket.on("stranger:msg", safeSocket(socket, "call:error", async ({ text } = {}) => {
    const restriction = await isSafetyRestricted(socket);
    if (restriction) {
      const expStr = restriction.restrictedUntil ? new Date(restriction.restrictedUntil).toLocaleString() : "later";
      socket.emit("call:error", {
        message: `Stranger Chat restricted until ${expStr} (${restriction.reason || "Safety policy"}).`,
      });
      leaveStrangerChat(socket.id, true);
      return;
    }
    const clientIp = getSocketIp(socket);
    const mLimit = checkRateLimit(socketRateLimits, `${socket.id}:smsg`, 15, 30 * 1000);
    const ipMsgLimit = checkRateLimit(ipRateLimits, `${clientIp}:smsg`, 45, 30 * 1000);
    if (!mLimit.allowed || !ipMsgLimit.allowed) {
      socket.emit("call:error", { message: "Slow down — message rate limit reached." });
      return;
    }
    const partnerId = strangerPairs.get(socket.id);
    if (!partnerId || !text) return;
    if (partnerId !== "AI_BUDDY" && !io.sockets.sockets.get(partnerId)) {
      leaveStrangerChat(socket.id, false);
      socket.emit("stranger:left");
      return;
    }
    const cleanText = sanitizeChatText(text, 500);
    if (!cleanText) return;
    const modCheck = moderateMessageContent(cleanText);
    if (!modCheck.ok) {
      socket.emit("stranger:msg_blocked", { code: modCheck.code, message: modCheck.warning });
      socket.emit("call:error", { message: modCheck.warning });
      return;
    }
    const timestamp = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    socket.emit("stranger:msg", { self: true, text: cleanText, timestamp });

    if (partnerId === "AI_BUDDY") {
      setTimeout(() => {
        if (strangerPairs.get(socket.id) === "AI_BUDDY") {
          const replyTime = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
          socket.emit("stranger:msg", {
            self: false,
            isAiBuddy: true,
            text: getAiBuddyReply(cleanText),
            timestamp: replyTime,
          });
        }
      }, 900);
      return;
    }

    io.to(partnerId).emit("stranger:msg", { self: false, text: cleanText, timestamp });
  }));

  socket.on("stranger:report", safeSocket(socket, "call:error", async ({ reason, blockUser = true } = {}) => {
    const clientIp = getSocketIp(socket);
    const rLimit = checkRateLimit(socketRateLimits, `${socket.id}:sreport`, 5, 10 * 60 * 1000);
    const ipRepLimit = checkRateLimit(ipRateLimits, `${clientIp}:sreport`, 10, 10 * 60 * 1000);
    if (!rLimit.allowed || !ipRepLimit.allowed) {
      socket.emit("call:error", { message: "Too many reports submitted. Please wait." });
      return;
    }
    const partnerId = strangerPairs.get(socket.id);
    if (!partnerId || partnerId === "AI_BUDDY") return;
    if (strangerReportedPairs.has(`${socket.id}:${partnerId}`)) return;
    strangerReportedPairs.set(`${socket.id}:${partnerId}`, true);

    const partnerSocket = io.sockets.sockets.get(partnerId);
    const reporter = users.get(socket.id);
    const reported = users.get(partnerId);

    await recordAbuseReport({
      source: "stranger_chat",
      reporterSocket: socket,
      reportedSocket: partnerSocket,
      reporterName: reporter?.name || "Anonymous Stranger",
      reportedName: reported?.name || "Anonymous Stranger",
      callId: null,
      reason,
    });

    if (blockUser && partnerSocket) {
      await addStrangerBlock(socket, partnerSocket);
    }
    if (!pgStore) saveDb(db);

    socket.emit("safety:reported", {
      message: blockUser ? "Stranger reported and blocked." : "Report submitted to KochiConnect safety team.",
    });
    leaveStrangerChat(socket.id, true);
  }));

  socket.on("stranger:block", safeSocket(socket, "call:error", async () => {
    const partnerId = strangerPairs.get(socket.id);
    if (!partnerId || partnerId === "AI_BUDDY") return;
    const partnerSocket = io.sockets.sockets.get(partnerId);
    if (partnerSocket) {
      await addStrangerBlock(socket, partnerSocket);
      if (!pgStore) saveDb(db);
    }
    socket.emit("safety:reported", { message: "Stranger blocked." });
    leaveStrangerChat(socket.id, true);
  }));

  socket.on("stranger:stop", () => {
    leaveStrangerChat(socket.id, true);
  });

  socket.on("disconnect", () => {
    for (const key of socketRateLimits.keys()) {
      if (key.startsWith(`${socket.id}:`)) socketRateLimits.delete(key);
    }
    leaveStrangerChat(socket.id, true);
    const user = users.get(socket.id);
    if (user?.currentCallId) {
      endCall(user.currentCallId, "disconnected");
    }
    if (user?.role === "caller" && user.callerKey && callerSockets.get(user.callerKey) === socket.id) {
      callerSockets.delete(user.callerKey);
    }
    if (user?.role === "host" && user.hostCode && hostSockets.get(user.hostCode) === socket.id) {
      hostSockets.delete(user.hostCode);
    }
    users.delete(socket.id);
    broadcastHosts();
  });
});

function enforceStagingIsolationGuard(env = process.env) {
  if (String(env.STAGING_ISOLATION_MODE || "").trim().toLowerCase() !== "true") {
    return;
  }
  const dbUrl = String(env.DATABASE_URL || "").trim();
  const forbiddenDb = [
    /vojxgbcqfyxygmrvizjj/i,
    /zvzagigjarwkrrwtcdqb/i,
    /umtnkilehgczngkyxhnm/i,
    /supabase\.co/i,
    /pooler\.supabase\.com/i,
  ];
  for (const pat of forbiddenDb) {
    if (pat.test(dbUrl)) {
      throw new Error("STAGING_ISOLATION_ABORT: Refusing to connect staging service to Supabase / production / Calorie DT database.");
    }
  }
  if (String(env.SUPABASE_URL || "").trim() || String(env.SUPABASE_SERVICE_KEY || "").trim()) {
    throw new Error("STAGING_ISOLATION_ABORT: SUPABASE_URL and SUPABASE_SERVICE_KEY must be empty in STAGING_ISOLATION_MODE.");
  }
  if (/^rzp_live_/i.test(String(env.RAZORPAY_KEY_ID || "").trim())) {
    throw new Error("STAGING_ISOLATION_ABORT: Live Razorpay keys (rzp_live_*) are forbidden in STAGING_ISOLATION_MODE.");
  }
  if (String(env.FAST2SMS_API_KEY || "").trim()) {
    throw new Error("STAGING_ISOLATION_ABORT: FAST2SMS_API_KEY is forbidden in STAGING_ISOLATION_MODE to prevent real customer SMS.");
  }
}

async function startApplication() {
  enforceStagingIsolationGuard();
  db = await initDb();
  if (pgStore) {
    runtimeAnonSecret = await pgStore.getOrCreateAnonSecret();
    await pgStore.recoverStaleCallsOnStartup();
  } else {
    ensurePaymentStores();
    if (Array.isArray(db.calls)) {
      let fixedStaleCalls = false;
      const nowIso = new Date().toISOString();
      for (const c of db.calls) {
        if (c && (!c.endedAt || c.status === "ringing" || c.status === "connecting" || c.status === "active")) {
          c.status = c.status === "ringing" ? "no_answer" : (c.status === "connecting" ? "media_failed" : "disconnected");
          c.endedAt = c.endedAt || nowIso;
          fixedStaleCalls = true;
        }
      }
      if (fixedStaleCalls) saveDb(db);
    }
  }
  const configuredAdminPin = process.env.ADMIN_PIN || db?.adminPin || "";
  if (IS_PRODUCTION && (!configuredAdminPin || String(configuredAdminPin).length < 6 || ["1234", "0000", "2468"].includes(String(configuredAdminPin)))) {
    securityMonitor.record({
      severity: "HIGH",
      category: "weak_admin_pin_config",
      title: "Weak or missing production ADMIN_PIN",
      summary: "Production ADMIN_PIN is missing, shorter than 6 characters, or uses a weak default.",
      affectedSystem: "admin_auth",
      accountAffected: true,
      actionTaken: "Logged security warning at startup",
      targetRef: "ADMIN_PIN",
    });
  }
  const hasTurn = (await getDynamicIceServers()).some((s) => String(s.urls).includes("turn:") || String(s.urls).includes("turns:"));
  server.listen(PORT, () => {
    console.log(
      `KochiConnect running at http://localhost:${PORT} (Mode: ${getDbMode()}, Supabase: ${Boolean(process.env.SUPABASE_URL)}, Agora: ${AGORA_VALID}, TURN: ${hasTurn})`
    );
    if (!AGORA_VALID && !hasTurn) {
      console.warn("[WebRTC] No Agora or TURN relay configured. Direct STUN-only P2P calls require same LAN/non-symmetric NAT.");
    }
  });
}

if (require.main === module) {
  startApplication().catch((err) => {
    console.error("Fatal startup error:", err);
    process.exit(1);
  });
}

module.exports = {
  app,
  server,
  io,
  startApplication,
  enforceStagingIsolationGuard,
  endCall,
  startBilling,
  users,
  activeCalls,
  asyncRoute,
  safeSocket,
};
