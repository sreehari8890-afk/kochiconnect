const express = require("express");
const http = require("http");
const path = require("path");
const crypto = require("crypto");
const { Server } = require("socket.io");
const { RtcTokenBuilder, RtcRole } = require("agora-token");
const { initDb, loadDb, saveDb } = require("./db");

const app = express();
const server = http.createServer(app);
const io = new Server(server);

app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

const PORT = process.env.PORT || 3000;
const HOST_SHARE = 0.4; // 40% to host, 60% platform margin
const BILLING_INTERVAL_MS = 10000; // Bill every 10 seconds (pro-rated from ₹/min)
const AGORA_APP_ID = process.env.AGORA_APP_ID || "";
const AGORA_APP_CERT = process.env.AGORA_APP_CERTIFICATE || "";
const RAZORPAY_KEY_ID = process.env.RAZORPAY_KEY_ID || "";
const RAZORPAY_KEY_SECRET = process.env.RAZORPAY_KEY_SECRET || "";
const ALLOWED_TOPUP_PACKS = new Set([99, 299, 499]);

let db = loadDb();

function buildAgoraConfig(channel, uid) {
  if (!AGORA_APP_ID || !AGORA_APP_CERT) return null;
  const now = Math.floor(Date.now() / 1000);
  const privilegeExpiredTs = now + 3600;
  const token = RtcTokenBuilder.buildTokenWithUid(
    AGORA_APP_ID,
    AGORA_APP_CERT,
    channel,
    uid,
    RtcRole.PUBLISHER,
    privilegeExpiredTs,
    privilegeExpiredTs
  );
  return { appId: AGORA_APP_ID, channel, token, uid };
}

// Live socket state
const users = new Map(); // socketId -> user object
const activeCalls = new Map(); // callId -> call object
const blockedPairs = new Set(); // "userA:userB"
const pendingOtps = new Map(); // phone -> { otp, expiresAt }
const pendingOrders = new Map(); // razorpayOrderId -> { phone, amount, credited }
const creditedPaymentIds = new Set(); // razorpay_payment_id idempotency guard

function normalizePhone(raw) {
  const digits = String(raw || "").replace(/\D/g, "");
  if (digits.length === 12 && digits.startsWith("91")) return digits.slice(2);
  return digits.length === 10 ? digits : "";
}

app.post("/api/auth/send-otp", async (req, res) => {
  const phone = normalizePhone(req.body.phone);
  if (!phone) {
    return res.status(400).json({ error: "Enter a valid 10-digit Indian mobile number." });
  }
  const otp = String(Math.floor(100000 + Math.random() * 900000));
  pendingOtps.set(phone, { otp, expiresAt: Date.now() + 5 * 60 * 1000 });

  // Optional real SMS via Fast2SMS if API key is configured in Render
  if (process.env.FAST2SMS_API_KEY) {
    try {
      await fetch("https://www.fast2sms.com/dev/bulkV2", {
        method: "POST",
        headers: {
          authorization: process.env.FAST2SMS_API_KEY,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          route: "otp",
          variables_values: otp,
          numbers: phone,
        }),
      });
      return res.json({ ok: true, mode: "sms" });
    } catch (err) {
      console.error("SMS send failed, falling back to demo OTP:", err.message);
    }
  }

  return res.json({ ok: true, mode: "demo", demoOtp: otp });
});

app.post("/api/auth/verify-otp", (req, res) => {
  const phone = normalizePhone(req.body.phone);
  const otp = String(req.body.otp || "").trim();
  const record = pendingOtps.get(phone);
  if (!phone || !record || record.expiresAt < Date.now() || record.otp !== otp) {
    return res.status(400).json({ error: "Invalid or expired OTP. Please try again." });
  }
  pendingOtps.delete(phone);

  const token = crypto.randomBytes(24).toString("hex");
  const displayName = String(req.body.name || "").trim().slice(0, 24);
  if (!db.callers[phone]) {
    db.callers[phone] = {
      phone,
      name: displayName || `User${phone.slice(-4)}`,
      balance: 100, // ₹100 free demo credits
      totalSpent: 0,
      sessionToken: token,
    };
  } else {
    if (displayName) db.callers[phone].name = displayName;
    db.callers[phone].sessionToken = token;
  }
  saveDb(db);

  return res.json({
    ok: true,
    phone,
    sessionToken: token,
    name: db.callers[phone].name,
    balance: db.callers[phone].balance,
  });
});

function isRazorpayEnabled() {
  return Boolean(RAZORPAY_KEY_ID && RAZORPAY_KEY_SECRET);
}

app.get("/api/payments/config", (req, res) => {
  res.json({
    enabled: isRazorpayEnabled(),
    keyId: isRazorpayEnabled() ? RAZORPAY_KEY_ID : null,
  });
});

app.post("/api/payments/create-order", async (req, res) => {
  if (!isRazorpayEnabled()) {
    return res.status(400).json({ error: "Razorpay keys not configured.", mode: "demo" });
  }
  const phone = normalizePhone(req.body.phone);
  const sessionToken = String(req.body.sessionToken || "");
  const amount = Number(req.body.amount);
  const callerRecord = phone ? db.callers[phone] : null;
  if (!callerRecord || !sessionToken || callerRecord.sessionToken !== sessionToken) {
    return res.status(401).json({ error: "Session expired. Please sign in again." });
  }
  if (!ALLOWED_TOPUP_PACKS.has(amount)) {
    return res.status(400).json({ error: "Invalid coin pack amount." });
  }

  try {
    const authHeader = Buffer.from(`${RAZORPAY_KEY_ID}:${RAZORPAY_KEY_SECRET}`).toString("base64");
    const rzpRes = await fetch("https://api.razorpay.com/v1/orders", {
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
    });
    const order = await rzpRes.json();
    if (!rzpRes.ok || !order.id) {
      return res.status(502).json({ error: order?.error?.description || "Failed to create Razorpay order." });
    }
    pendingOrders.set(order.id, { phone, amount, credited: false });
    return res.json({
      orderId: order.id,
      amount: order.amount,
      currency: order.currency,
      keyId: RAZORPAY_KEY_ID,
    });
  } catch (err) {
    return res.status(502).json({ error: "Payment gateway unreachable. Try again." });
  }
});

app.post("/api/payments/verify", (req, res) => {
  if (!isRazorpayEnabled()) {
    return res.status(400).json({ error: "Razorpay keys not configured." });
  }
  const phone = normalizePhone(req.body.phone);
  const sessionToken = String(req.body.sessionToken || "");
  const callerRecord = phone ? db.callers[phone] : null;
  if (!callerRecord || !sessionToken || callerRecord.sessionToken !== sessionToken) {
    return res.status(401).json({ error: "Session expired." });
  }

  const orderId = String(req.body.razorpay_order_id || "");
  const paymentId = String(req.body.razorpay_payment_id || "");
  const signature = String(req.body.razorpay_signature || "");
  const order = pendingOrders.get(orderId);
  if (!order || order.phone !== phone || !paymentId || !signature) {
    return res.status(400).json({ error: "Invalid payment verification payload." });
  }
  if (order.credited || creditedPaymentIds.has(paymentId)) {
    return res.json({ ok: true, balance: callerRecord.balance });
  }

  const expectedSig = crypto
    .createHmac("sha256", RAZORPAY_KEY_SECRET)
    .update(`${orderId}|${paymentId}`)
    .digest("hex");

  const sigBuf = Buffer.from(signature, "utf8");
  const expBuf = Buffer.from(expectedSig, "utf8");
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return res.status(400).json({ error: "Payment signature verification failed." });
  }

  order.credited = true;
  creditedPaymentIds.add(paymentId);
  callerRecord.balance = Number((callerRecord.balance + order.amount).toFixed(2));
  saveDb(db);

  for (const user of users.values()) {
    if (user.role === "caller" && user.callerKey === phone) {
      user.balance = callerRecord.balance;
      io.to(user.id).emit("wallet:updated", { balance: user.balance });
    }
  }

  return res.json({ ok: true, balance: callerRecord.balance });
});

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
    if (partnerId !== "AI_BUDDY") {
      strangerPairs.delete(partnerId);
      if (notifyPartner) {
        io.to(partnerId).emit("stranger:left");
      }
    }
  }
}

function requireAdmin(req, res, next) {
  const pin = req.headers["x-admin-pin"];
  if (pin !== db.adminPin) {
    return res.status(401).json({ error: "Invalid Admin PIN" });
  }
  next();
}

app.get("/api/admin/overview", requireAdmin, (req, res) => {
  const totalRevenue = db.calls.reduce((sum, c) => sum + c.totalCharged, 0);
  const totalHostShare = db.calls.reduce((sum, c) => sum + c.hostEarned, 0);
  res.json({
    totalRevenue: Number(totalRevenue.toFixed(2)),
    platformProfit: Number((totalRevenue - totalHostShare).toFixed(2)),
    totalHostShare: Number(totalHostShare.toFixed(2)),
    hosts: Object.values(db.hosts),
    calls: db.calls.slice(0, 30),
    reports: db.reports.slice(0, 30),
  });
});

app.post("/api/admin/hosts", requireAdmin, (req, res) => {
  const rawCode = String(req.body.code || "").trim().toUpperCase().replace(/[^A-Z0-9_-]/g, "");
  const displayName = String(req.body.displayName || "").trim().slice(0, 24);
  if (!rawCode || !displayName) {
    return res.status(400).json({ error: "Host Code and Display Name are required." });
  }
  if (db.hosts[rawCode]) {
    return res.status(409).json({ error: "That Host Code already exists." });
  }
  db.hosts[rawCode] = {
    code: rawCode,
    displayName,
    gender: req.body.gender || "Female",
    language: req.body.language || "Malayalam / English",
    ratePerMin: Math.max(5, Number(req.body.ratePerMin) || 10),
    upiId: "",
    totalEarned: 0,
    totalPaid: 0,
    totalMinutes: 0,
  };
  saveDb(db);
  res.json({ host: db.hosts[rawCode] });
});

app.post("/api/admin/hosts/:code/pay", requireAdmin, (req, res) => {
  const code = String(req.params.code || "").toUpperCase();
  const host = db.hosts[code];
  if (!host) return res.status(404).json({ error: "Host not found" });
  host.totalPaid = host.totalEarned;
  saveDb(db);
  res.json({ host });
});

function isBlocked(userA, userB) {
  return blockedPairs.has(`${userA}:${userB}`) || blockedPairs.has(`${userB}:${userA}`);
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

function endCall(callId, reason = "ended") {
  const call = activeCalls.get(callId);
  if (!call) return;

  clearInterval(call.timer);
  activeCalls.delete(callId);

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

  if (call.elapsedSec > 0) {
    db.calls.unshift({
      id: callId,
      callerName: caller?.name || "Caller",
      hostName: host?.name || "Host",
      hostCode: host?.hostCode || "",
      durationSec: call.elapsedSec,
      totalCharged: call.totalCharged,
      hostEarned: call.hostEarned,
      endedAt: new Date().toISOString(),
    });
    saveDb(db);
  }

  broadcastHosts();
}

function startBilling(call) {
  const chargePerTick = Number(((call.ratePerMin / 60) * (BILLING_INTERVAL_MS / 1000)).toFixed(2));

  call.timer = setInterval(() => {
    const caller = users.get(call.callerId);
    const host = users.get(call.hostId);

    if (!caller || !host) {
      endCall(call.id, "disconnected");
      return;
    }

    if (caller.balance < chargePerTick) {
      endCall(call.id, "insufficient_balance");
      return;
    }

    caller.balance = Number((caller.balance - chargePerTick).toFixed(2));
    const hostCut = Number((chargePerTick * HOST_SHARE).toFixed(2));
    host.earnings = Number((host.earnings + hostCut).toFixed(2));

    if (caller.callerKey && db.callers[caller.callerKey]) {
      db.callers[caller.callerKey].balance = caller.balance;
      db.callers[caller.callerKey].totalSpent = Number(
        (db.callers[caller.callerKey].totalSpent + chargePerTick).toFixed(2)
      );
    }
    if (host.hostCode && db.hosts[host.hostCode]) {
      db.hosts[host.hostCode].totalEarned = Number(
        (db.hosts[host.hostCode].totalEarned + hostCut).toFixed(2)
      );
      db.hosts[host.hostCode].totalMinutes = Number(
        (db.hosts[host.hostCode].totalMinutes + BILLING_INTERVAL_MS / 60000).toFixed(2)
      );
    }
    saveDb(db);

    call.elapsedSec += BILLING_INTERVAL_MS / 1000;
    call.totalCharged = Number((call.totalCharged + chargePerTick).toFixed(2));
    call.hostEarned = Number((call.hostEarned + hostCut).toFixed(2));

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
  }, BILLING_INTERVAL_MS);
}

io.on("connection", (socket) => {
  socket.on("user:register", (payload) => {
    const role = payload.role === "host" ? "host" : "caller";

    if (role === "host") {
      const code = String(payload.hostCode || "").trim().toUpperCase();
      const hostRecord = db.hosts[code];
      if (!hostRecord) {
        socket.emit("register:error", {
          message: "Invalid Host Invite Code. Ask the KochiConnect Admin for your code.",
        });
        return;
      }

      const user = {
        id: socket.id,
        hostCode: code,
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
        earnings: Number((hostRecord.totalEarned - hostRecord.totalPaid).toFixed(2)),
      };

      users.set(socket.id, user);
      socket.emit("user:registered", user);
      broadcastHosts();
      return;
    }

    const phone = normalizePhone(payload.phone);
    const sessionToken = String(payload.sessionToken || "");
    const callerRecord = phone ? db.callers[phone] : null;
    if (!callerRecord || !sessionToken || callerRecord.sessionToken !== sessionToken) {
      socket.emit("register:error", {
        message: "Please verify your 10-digit mobile number with OTP first.",
      });
      return;
    }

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
      balance: callerRecord.balance,
      earnings: 0,
    };

    users.set(socket.id, user);
    socket.emit("user:registered", user);
    broadcastHosts();
  });

  socket.on("host:update_upi", ({ upiId }) => {
    const user = users.get(socket.id);
    if (!user || user.role !== "host" || !user.hostCode) return;
    const cleanUpi = String(upiId || "").trim().slice(0, 60);
    db.hosts[user.hostCode].upiId = cleanUpi;
    user.upiId = cleanUpi;
    saveDb(db);
    socket.emit("host:upi_saved", { upiId: cleanUpi });
  });

  socket.on("wallet:topup", ({ amount }) => {
    if (isRazorpayEnabled()) {
      socket.emit("call:error", { message: "Use UPI Checkout to top up your wallet." });
      return;
    }
    const user = users.get(socket.id);
    if (!user || user.role !== "caller") return;
    const validAmount = Number(amount);
    if (!ALLOWED_TOPUP_PACKS.has(validAmount)) return;

    user.balance = Number((user.balance + validAmount).toFixed(2));
    if (user.callerKey && db.callers[user.callerKey]) {
      db.callers[user.callerKey].balance = user.balance;
      saveDb(db);
    }
    socket.emit("wallet:updated", { balance: user.balance });
  });

  socket.on("host:toggle", ({ online }) => {
    const user = users.get(socket.id);
    if (!user || user.role !== "host") return;
    user.online = Boolean(online);
    socket.emit("user:registered", user);
    broadcastHosts();
  });

  socket.on("call:request", ({ hostId, genderFilter }) => {
    const caller = users.get(socket.id);
    if (!caller || caller.role !== "caller" || caller.inCall) return;

    let targetHost = null;

    if (hostId) {
      const candidate = users.get(hostId);
      if (candidate && candidate.role === "host" && candidate.online && !candidate.inCall && !isBlocked(caller.id, candidate.id)) {
        targetHost = candidate;
      }
    } else {
      // Random available host matching optional gender filter
      const available = [];
      for (const u of users.values()) {
        if (u.role === "host" && u.online && !u.inCall && !isBlocked(caller.id, u.id)) {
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
      socket.emit("call:error", { message: "No matching hosts are available right now." });
      return;
    }

    const minNeeded = Number(((targetHost.ratePerMin / 60) * (BILLING_INTERVAL_MS / 1000)).toFixed(2));
    if (caller.balance < minNeeded) {
      socket.emit("call:error", { message: "Insufficient wallet balance. Please add coins." });
      return;
    }

    const callId = `call_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
    const call = {
      id: callId,
      callerId: caller.id,
      hostId: targetHost.id,
      ratePerMin: targetHost.ratePerMin,
      elapsedSec: 0,
      totalCharged: 0,
      hostEarned: 0,
      status: "ringing",
      timer: null,
    };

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
  });

  socket.on("call:accept", ({ callId }) => {
    const call = activeCalls.get(callId);
    if (!call || call.hostId !== socket.id || call.status !== "ringing") return;

    call.status = "active";
    const caller = users.get(call.callerId);
    const host = users.get(call.hostId);

    io.to(call.callerId).emit("call:started", {
      callId,
      role: "caller",
      peerId: call.hostId,
      peerName: host?.name || "Host",
      ratePerMin: call.ratePerMin,
      agora: buildAgoraConfig(callId, 1),
    });

    io.to(call.hostId).emit("call:started", {
      callId,
      role: "host",
      peerId: call.callerId,
      peerName: caller?.name || "Caller",
      ratePerMin: call.ratePerMin,
      agora: buildAgoraConfig(callId, 2),
    });

    startBilling(call);
  });

  socket.on("call:reject", ({ callId }) => {
    const call = activeCalls.get(callId);
    if (!call) return;
    endCall(callId, "rejected");
  });

  socket.on("call:end", ({ callId }) => {
    const call = activeCalls.get(callId);
    if (!call) return;
    if (socket.id !== call.callerId && socket.id !== call.hostId) return;
    endCall(callId, "ended_by_user");
  });

  socket.on("call:report", ({ callId, reason, blockUser }) => {
    const call = activeCalls.get(callId);
    const reporter = users.get(socket.id);
    if (!call || !reporter) return;
    if (socket.id !== call.callerId && socket.id !== call.hostId) return;

    const peerId = socket.id === call.callerId ? call.hostId : call.callerId;
    const peer = users.get(peerId);

    db.reports.unshift({
      id: `rep_${Date.now()}`,
      reporterName: reporter.name,
      reportedName: peer?.name || "Unknown",
      callId,
      reason: String(reason || "Inappropriate behavior").slice(0, 200),
      createdAt: new Date().toISOString(),
    });
    saveDb(db);

    if (blockUser && peerId) {
      blockedPairs.add(`${socket.id}:${peerId}`);
    }

    socket.emit("safety:reported", {
      message: blockUser ? "User reported and blocked." : "Report submitted to Connect Kochi safety team.",
    });
    endCall(callId, blockUser ? "blocked" : "reported");
  });

  // WebRTC signaling relay
  socket.on("webrtc:signal", ({ to, signal }) => {
    io.to(to).emit("webrtc:signal", { from: socket.id, signal });
  });

  // In-call text chat
  socket.on("chat:message", ({ callId, text }) => {
    const call = activeCalls.get(callId);
    const sender = users.get(socket.id);
    if (!call || !sender || !text) return;
    if (socket.id !== call.callerId && socket.id !== call.hostId) return;

    const cleanText = String(text).trim().slice(0, 500);
    if (!cleanText) return;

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

  // Anonymous Stranger-to-Stranger Text Chat (no name or gender shared)
  socket.on("stranger:find", () => {
    leaveStrangerChat(socket.id, true);
    const partnerId = strangerQueue.find((id) => id !== socket.id && io.sockets.sockets.get(id));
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
  });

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

  socket.on("stranger:msg", ({ text }) => {
    const partnerId = strangerPairs.get(socket.id);
    if (!partnerId || !text) return;
    const cleanText = String(text).trim().slice(0, 500);
    if (!cleanText) return;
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
  });

  socket.on("stranger:stop", () => {
    leaveStrangerChat(socket.id, true);
  });

  socket.on("disconnect", () => {
    leaveStrangerChat(socket.id, true);
    const user = users.get(socket.id);
    if (user?.currentCallId) {
      endCall(user.currentCallId, "disconnected");
    }
    users.delete(socket.id);
    broadcastHosts();
  });
});

initDb().then((loaded) => {
  db = loaded;
  server.listen(PORT, () => {
    console.log(`KochiConnect running at http://localhost:${PORT} (Supabase: ${Boolean(process.env.SUPABASE_URL)}, Agora: ${Boolean(AGORA_APP_ID)})`);
  });
});
