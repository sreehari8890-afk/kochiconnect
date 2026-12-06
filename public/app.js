const socket = io();

let currentUser = null;
let selectedRole = "caller";
let activeCall = null;
let peerConnection = null;
let localStream = null;
let agoraClient = null;
let agoraLocalTrack = null;
let isMuted = false;
let pendingIncomingCallId = null;
let pendingRingingCallId = null;
let deferredInstallPrompt = null;

const rtcConfig = {
  iceServers: [{ urls: "stun:stun.l.google.com:19302" }],
};

// Register PWA Service Worker
if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("/sw.js").catch(() => {});
}

const installAppBtn = document.getElementById("installAppBtn");
window.addEventListener("beforeinstallprompt", (e) => {
  e.preventDefault();
  deferredInstallPrompt = e;
  installAppBtn.classList.remove("hidden");
});

installAppBtn.addEventListener("click", async () => {
  if (!deferredInstallPrompt) return;
  deferredInstallPrompt.prompt();
  await deferredInstallPrompt.userChoice;
  deferredInstallPrompt = null;
  installAppBtn.classList.add("hidden");
});

// Elements
const setupView = document.getElementById("setupView");
const appShell = document.getElementById("appShell");
const joinModal = document.getElementById("joinModal");
const popHeroBg = document.getElementById("popHeroBg");
const callerView = document.getElementById("callerView");
const hostView = document.getElementById("hostView");
const callView = document.getElementById("callView");
const userBadge = document.getElementById("userBadge");
const callerFields = document.getElementById("callerFields");
const hostCodeField = document.getElementById("hostCodeField");
const nameInput = document.getElementById("nameInput");
const phoneInput = document.getElementById("phoneInput");
const otpBox = document.getElementById("otpBox");
const otpInput = document.getElementById("otpInput");
const otpHint = document.getElementById("otpHint");
const sendOtpBtn = document.getElementById("sendOtpBtn");
const hostCodeInput = document.getElementById("hostCodeInput");

let verifiedPhone = localStorage.getItem("kc_phone") || "";
let verifiedToken = localStorage.getItem("kc_token") || "";
if (verifiedPhone && phoneInput) {
  phoneInput.value = verifiedPhone;
}

sendOtpBtn?.addEventListener("click", async () => {
  const phone = phoneInput.value.trim();
  if (!phone) return showToast("Enter your 10-digit mobile number.");
  sendOtpBtn.disabled = true;
  sendOtpBtn.textContent = "Sending...";
  try {
    const res = await fetch("/api/auth/send-otp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ phone }),
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.error || "Could not send OTP.");
    } else {
      otpBox.classList.remove("hidden");
      otpInput.required = true;
      otpHint.textContent = data.demoOtp
        ? `Demo OTP: ${data.demoOtp} (Add FAST2SMS_API_KEY in Render for live SMS)`
        : "OTP sent via SMS to your mobile number!";
      otpInput.focus();
      showToast(data.demoOtp ? `Demo OTP: ${data.demoOtp}` : "OTP sent!");
    }
  } catch {
    showToast("Network error sending OTP.");
  } finally {
    sendOtpBtn.disabled = false;
    sendOtpBtn.textContent = "Resend OTP";
  }
});

// Rotate hero background between periwinkle and soft pink like OkCupid
if (popHeroBg) {
  setInterval(() => popHeroBg.classList.toggle("alt-pink"), 5000);
}

// White-Screen Logo Splash Intro (auto-dismisses after 1.35s)
const splashScreen = document.getElementById("splashScreen");
if (splashScreen) {
  setTimeout(() => {
    splashScreen.classList.add("splash-hide");
    setTimeout(() => splashScreen.remove(), 650);
  }, 1350);
}

// Background Vibe Music (Romantic Flute Instrumental Only on Loop, mobile-safe)
const bgMusic = document.getElementById("bgMusic");
const musicToggleBtn = document.getElementById("musicToggleBtn");
let userPausedMusic = false;

function updateMusicBtn(isPlaying) {
  if (!musicToggleBtn) return;
  if (isPlaying) {
    musicToggleBtn.textContent = "🎵 Flute Playing";
    musicToggleBtn.classList.add("playing");
  } else {
    musicToggleBtn.textContent = "🎵 Flute Music";
    musicToggleBtn.classList.remove("playing");
  }
}

function tryPlayBgMusic() {
  if (!bgMusic || userPausedMusic || activeCall) return;
  const playPromise = bgMusic.play();
  if (playPromise && typeof playPromise.then === "function") {
    playPromise
      .then(() => {
        updateMusicBtn(true);
        removeUnlockListeners();
      })
      .catch(() => {});
  }
}

function unlockMobileAudio() {
  tryPlayBgMusic();
}

function removeUnlockListeners() {
  document.removeEventListener("click", unlockMobileAudio);
  document.removeEventListener("touchend", unlockMobileAudio);
  document.removeEventListener("keydown", unlockMobileAudio);
}

if (bgMusic && musicToggleBtn) {
  bgMusic.volume = 0.35;
  bgMusic.loop = true;

  // 1. Try auto-playing immediately on open
  tryPlayBgMusic();
  // 2. Mobile Chrome/Safari unlock on first tap/click anywhere
  document.addEventListener("click", unlockMobileAudio);
  document.addEventListener("touchend", unlockMobileAudio);
  document.addEventListener("keydown", unlockMobileAudio);

  musicToggleBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    if (bgMusic.paused) {
      userPausedMusic = false;
      tryPlayBgMusic();
    } else {
      userPausedMusic = true;
      bgMusic.pause();
      updateMusicBtn(false);
    }
  });
}

// Always-Visible Right-Side Rotating Hook (Malayalam)
const hookMessages = [
  "സംസാരിക്കാൻ ആരുമില്ലേ?",
  "നമുക്ക് സംസാരിക്കാം.",
  "അപരിചിതരിൽ നിന്ന് സുഹൃത്തുക്കളിലേക്ക്... ♥",
  "വരൂ, കണക്ട് ചെയ്യാം!",
];
let hookIdx = 0;
const hookTextEl = document.getElementById("hookText");
const floatingHookEl = document.getElementById("floatingHook");
if (hookTextEl) {
  setInterval(() => {
    hookIdx = (hookIdx + 1) % hookMessages.length;
    hookTextEl.style.opacity = "0";
    setTimeout(() => {
      hookTextEl.textContent = hookMessages[hookIdx];
      hookTextEl.style.opacity = "1";
    }, 220);
  }, 2800);
}
document.getElementById("hookConnectBtn")?.addEventListener("click", () => {
  joinModal.classList.remove("hidden");
});

// Open/Close Join Modal
document.getElementById("openJoinTopBtn")?.addEventListener("click", () => joinModal.classList.remove("hidden"));
document.getElementById("openJoinHeroBtn")?.addEventListener("click", () => joinModal.classList.remove("hidden"));
document.getElementById("closeJoinModal")?.addEventListener("click", () => joinModal.classList.add("hidden"));

// Image Preview Pop-up Modal
const photoPopupModal = document.getElementById("photoPopupModal");
document.querySelectorAll(".clickable-photo").forEach((card) => {
  card.addEventListener("click", () => {
    document.getElementById("photoPopupImg").src = card.dataset.popupImg;
    document.getElementById("photoPopupTitle").textContent = card.dataset.popupTitle;
    document.getElementById("photoPopupSub").textContent = card.dataset.popupSub;
    document.getElementById("photoPopupRate").textContent = card.dataset.popupRate;
    photoPopupModal.classList.remove("hidden");
  });
});
document.getElementById("closePhotoPopup")?.addEventListener("click", () => {
  photoPopupModal.classList.add("hidden");
});
photoPopupModal?.addEventListener("click", (e) => {
  if (e.target === photoPopupModal) photoPopupModal.classList.add("hidden");
});
document.getElementById("photoPopupCallBtn")?.addEventListener("click", () => {
  photoPopupModal.classList.add("hidden");
  joinModal.classList.remove("hidden");
});

// Legal Policy Modal Content (Razorpay & 18+ Compliance)
const legalContent = {
  terms: {
    title: "Terms of Service (18+)",
    body: "<p><strong>1. Eligibility:</strong> You must be at least 18 years old to use Connect Kochi.</p><p><strong>2. Strictly SFW Community:</strong> Connect Kochi is a friendly voice and chat platform. Harassment, hate speech, nudity, or explicit solicitation is strictly prohibited and results in an immediate ban.</p><p><strong>3. Pay-Per-Minute Billing:</strong> Callers pay per minute from their prepaid wallet. Hosts earn a revenue share for active call minutes.</p>",
  },
  privacy: {
    title: "Privacy Policy",
    body: "<p><strong>1. Data We Collect:</strong> Display name, gender preference, language, and call/transaction logs needed to run the service.</p><p><strong>2. Audio Privacy:</strong> Calls are private 1-on-1 sessions. We do not sell your personal contact details to third parties.</p><p><strong>3. Blocking:</strong> Blocked users cannot match with or call you again.</p>",
  },
  refund: {
    title: "Refund & Cancellation Policy",
    body: "<p><strong>1. Wallet Top-ups:</strong> Unused wallet coin packs are non-transferable. If a payment is debited by your bank/UPI without crediting coins, it is automatically refunded within 5–7 business days.</p><p><strong>2. Call Drops:</strong> Billing stops the moment a call disconnects.</p>",
  },
  safety: {
    title: "18+ Safety & Grievance Officer",
    body: "<p><strong>Zero Tolerance for Abuse:</strong> Use the in-call <em>Report / Block</em> button anytime to immediately disconnect and block a user.</p><p><strong>Grievance Support (Kochi):</strong> Contact <em>safety@connectkochi.in</em> for urgent takedowns or account appeals (responded within 24 hours).</p>",
  },
};

const legalModal = document.getElementById("legalModal");
document.querySelectorAll(".legal-link").forEach((btn) => {
  btn.addEventListener("click", () => {
    const doc = legalContent[btn.dataset.legal];
    if (!doc) return;
    document.getElementById("legalTitle").textContent = doc.title;
    document.getElementById("legalBody").innerHTML = doc.body;
    legalModal.classList.remove("hidden");
  });
});
document.getElementById("closeLegalModal")?.addEventListener("click", () => legalModal.classList.add("hidden"));
document.getElementById("okLegalModal")?.addEventListener("click", () => legalModal.classList.add("hidden"));

// In-Call Report / Block Modal
const reportModal = document.getElementById("reportModal");
document.getElementById("openReportBtn")?.addEventListener("click", () => reportModal.classList.remove("hidden"));
document.getElementById("closeReportModal")?.addEventListener("click", () => reportModal.classList.add("hidden"));
document.getElementById("reportForm")?.addEventListener("submit", (e) => {
  e.preventDefault();
  if (!activeCall) return;
  socket.emit("call:report", {
    callId: activeCall.callId,
    reason: document.getElementById("reportReason").value,
    blockUser: document.getElementById("blockUserCheck").checked,
  });
  reportModal.classList.add("hidden");
});
socket.on("safety:reported", ({ message }) => showToast(message));

// Anonymous Stranger-to-Stranger Chat Box
const strangerModal = document.getElementById("strangerModal");
const strangerStatus = document.getElementById("strangerStatus");
const strangerMessages = document.getElementById("strangerMessages");
const strangerInput = document.getElementById("strangerInput");
const strangerSendBtn = document.getElementById("strangerSendBtn");

function addStrangerSystem(text) {
  const div = document.createElement("div");
  div.className = "s-sys";
  div.textContent = text;
  strangerMessages.appendChild(div);
  strangerMessages.scrollTop = strangerMessages.scrollHeight;
}

function openStrangerChat() {
  strangerMessages.innerHTML = "";
  strangerInput.disabled = true;
  strangerSendBtn.disabled = true;
  strangerModal.classList.remove("hidden");
  socket.emit("stranger:find");
}

function closeStrangerChat() {
  socket.emit("stranger:stop");
  strangerModal.classList.add("hidden");
}

document.getElementById("openStrangerHeroBtn")?.addEventListener("click", openStrangerChat);
document.getElementById("openStrangerAppBtn")?.addEventListener("click", openStrangerChat);
document.getElementById("openStrangerNavBtn")?.addEventListener("click", openStrangerChat);
document.getElementById("closeStrangerModal")?.addEventListener("click", closeStrangerChat);
document.getElementById("stopStrangerBtn")?.addEventListener("click", closeStrangerChat);
document.getElementById("aiBuddyBtn")?.addEventListener("click", () => {
  strangerMessages.innerHTML = "";
  strangerInput.disabled = true;
  strangerSendBtn.disabled = true;
  socket.emit("stranger:ai_start");
});

document.getElementById("nextStrangerBtn")?.addEventListener("click", () => {
  strangerMessages.innerHTML = "";
  strangerInput.disabled = true;
  strangerSendBtn.disabled = true;
  socket.emit("stranger:find");
});

let aiSuggestTimer = null;

socket.on("stranger:waiting", () => {
  strangerStatus.textContent = "Searching for a random stranger...";
  addStrangerSystem("Waiting for someone in Kochi to join...");
  clearTimeout(aiSuggestTimer);
  aiSuggestTimer = setTimeout(() => {
    if (strangerInput.disabled && !strangerModal.classList.contains("hidden")) {
      addStrangerSystem("Quiet right now! Tap '🤖 AI Buddy (Bot)' below to chat instantly for free.");
    }
  }, 5000);
});

socket.on("stranger:matched", (meta = {}) => {
  clearTimeout(aiSuggestTimer);
  strangerMessages.innerHTML = "";
  strangerStatus.textContent = meta.isAiBuddy ? "Connected to Kochi AI Buddy (Bot)" : "Connected to a Stranger";
  strangerInput.disabled = false;
  strangerSendBtn.disabled = false;
  strangerInput.focus();
  addStrangerSystem(
    meta.isAiBuddy
      ? "Chatting with Kochi AI Buddy (Automated Bot — Free). Tap 'Next Stranger' anytime to look for a real person!"
      : "You are now chatting with a random Stranger. Say hi!"
  );
});

socket.on("stranger:left", () => {
  strangerStatus.textContent = "Stranger disconnected";
  strangerInput.disabled = true;
  strangerSendBtn.disabled = true;
  addStrangerSystem("Stranger has left. Tap 'Next Stranger' or '🤖 AI Buddy (Bot)'!");
});

document.getElementById("strangerForm")?.addEventListener("submit", (e) => {
  e.preventDefault();
  const text = strangerInput.value.trim();
  if (!text) return;
  socket.emit("stranger:msg", { text });
  strangerInput.value = "";
});

socket.on("stranger:msg", ({ self, isAiBuddy, text, timestamp }) => {
  const div = document.createElement("div");
  div.className = `s-msg ${self ? "self" : ""}`;
  const senderLabel = self ? "You" : isAiBuddy ? "AI Buddy (Bot)" : "Stranger";
  div.innerHTML = `<div class="msg-meta">${senderLabel} &bull; ${timestamp}</div><div></div>`;
  div.querySelector("div:last-child").textContent = text;
  strangerMessages.appendChild(div);
  strangerMessages.scrollTop = strangerMessages.scrollHeight;
});
const rateField = document.getElementById("rateField");
const hostsList = document.getElementById("hostsList");
const hostCount = document.getElementById("hostCount");
const callerBalance = document.getElementById("callerBalance");
const callerBalanceBig = document.getElementById("callerBalanceBig");
const hostEarnings = document.getElementById("hostEarnings");
const hostRateInfo = document.getElementById("hostRateInfo");
const hostStatusPill = document.getElementById("hostStatusPill");
const toggleOnlineBtn = document.getElementById("toggleOnlineBtn");
const incomingModal = document.getElementById("incomingModal");
const incomingText = document.getElementById("incomingText");
const ringingBanner = document.getElementById("ringingBanner");
const ringingText = document.getElementById("ringingText");
const remoteAudio = document.getElementById("remoteAudio");
const chatMessages = document.getElementById("chatMessages");
const toastEl = document.getElementById("toast");

function showToast(msg) {
  toastEl.textContent = msg;
  toastEl.classList.remove("hidden");
  setTimeout(() => toastEl.classList.add("hidden"), 3500);
}

function formatTime(sec) {
  const m = String(Math.floor(sec / 60)).padStart(2, "0");
  const s = String(sec % 60).padStart(2, "0");
  return `${m}:${s}`;
}

function updateCallerBalanceUI(amount) {
  const formatted = `₹${amount.toFixed(2)}`;
  callerBalance.textContent = formatted;
  callerBalanceBig.textContent = formatted;
}

// Caller bottom nav tabs
function switchCallerTab(tabName) {
  document.getElementById("tabDiscover").classList.toggle("hidden", tabName !== "discover");
  document.getElementById("tabWallet").classList.toggle("hidden", tabName !== "wallet");
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabName);
  });
}

document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => switchCallerTab(btn.dataset.tab));
});

document.getElementById("quickTopupJump").addEventListener("click", () => {
  switchCallerTab("wallet");
});

// Private Host Portal mode via ?host=1 (normal callers never see Host tab)
const isHostPortal = new URLSearchParams(window.location.search).get("host") === "1";
if (isHostPortal) {
  selectedRole = "host";
  callerFields.classList.add("hidden");
  hostCodeField.classList.remove("hidden");
  nameInput.required = false;
  phoneInput.required = false;
  hostCodeInput.required = true;
  const titleEl = document.getElementById("joinModalTitle");
  if (titleEl) titleEl.textContent = "Host Portal ♥";
  setTimeout(() => joinModal.classList.remove("hidden"), 1500);
}

// Registration (Phone OTP verified for Callers, Invite Code for Hosts)
document.getElementById("setupForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (selectedRole === "host") {
    socket.emit("user:register", {
      role: "host",
      hostCode: hostCodeInput.value,
    });
    return;
  }

  const enteredPhone = phoneInput.value.replace(/\D/g, "").slice(-10);
  if (enteredPhone.length !== 10) {
    showToast("Please enter a valid 10-digit mobile number.");
    return;
  }

  // If phone changed or not yet verified, verify OTP first
  if (enteredPhone !== verifiedPhone || !verifiedToken || !otpBox.classList.contains("hidden")) {
    const otp = otpInput.value.trim();
    if (!otp) {
      showToast("Click 'Send OTP' and enter the 6-digit OTP first.");
      return;
    }
    const res = await fetch("/api/auth/verify-otp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        phone: enteredPhone,
        otp,
        name: nameInput.value.trim(),
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.error || "Invalid OTP.");
      return;
    }
    verifiedPhone = data.phone;
    verifiedToken = data.sessionToken;
    localStorage.setItem("kc_phone", verifiedPhone);
    localStorage.setItem("kc_token", verifiedToken);
  }

  socket.emit("user:register", {
    role: "caller",
    phone: verifiedPhone,
    sessionToken: verifiedToken,
    name: nameInput.value,
    gender: document.getElementById("genderInput").value,
    language: document.getElementById("langInput").value,
  });
});

socket.on("register:error", ({ message }) => showToast(message));

socket.on("user:registered", (user) => {
  currentUser = user;
  setupView.classList.add("hidden");
  joinModal.classList.add("hidden");
  floatingHookEl?.classList.add("hidden");
  appShell.classList.remove("hidden");
  userBadge.textContent = `${user.name} • ${user.role.toUpperCase()}`;
  userBadge.classList.remove("hidden");

  if (user.role === "caller") {
    callerView.classList.remove("hidden");
    updateCallerBalanceUI(user.balance);
  } else {
    hostView.classList.remove("hidden");
    hostEarnings.textContent = `₹${user.earnings.toFixed(2)}`;
    hostRateInfo.textContent = `Rate: ₹${user.ratePerMin}/min`;
    hostStatusPill.textContent = user.online ? "Online" : "Offline";
    hostStatusPill.classList.toggle("offline", !user.online);
    toggleOnlineBtn.textContent = user.online ? "Go Offline" : "Go Online";
    const upiInput = document.getElementById("hostUpiInput");
    if (upiInput && user.upiId) upiInput.value = user.upiId;
  }
});

// Host UPI Save
document.getElementById("upiForm")?.addEventListener("submit", (e) => {
  e.preventDefault();
  const upiId = document.getElementById("hostUpiInput").value.trim();
  socket.emit("host:update_upi", { upiId });
});
socket.on("host:upi_saved", () => showToast("Private UPI ID saved for payouts!"));

// Caller top-up (Live Razorpay UPI Checkout when configured, Demo fallback otherwise)
let razorpayEnabled = false;
fetch("/api/payments/config")
  .then((r) => (r.ok ? r.json() : null))
  .then((cfg) => {
    if (cfg && cfg.enabled) {
      razorpayEnabled = true;
      const noteEl = document.getElementById("walletModeNote");
      if (noteEl) noteEl.textContent = "Instant UPI, GPay, PhonePe & Card Top-up via Razorpay";
    }
  })
  .catch(() => {});

document.querySelectorAll(".topup-btn").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const amount = Number(btn.dataset.amount);
    if (!razorpayEnabled) {
      socket.emit("wallet:topup", { amount });
      return;
    }
    if (!window.Razorpay) {
      showToast("Razorpay checkout is loading. Please try again.");
      return;
    }
    try {
      const res = await fetch("/api/payments/create-order", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          phone: verifiedPhone,
          sessionToken: verifiedToken,
          amount,
        }),
      });
      const order = await res.json();
      if (!res.ok) {
        showToast(order.error || "Could not start payment.");
        return;
      }
      const rzp = new window.Razorpay({
        key: order.keyId,
        amount: order.amount,
        currency: order.currency,
        name: "KochiConnect ♥",
        description: `₹${amount} Wallet Coin Pack`,
        order_id: order.orderId,
        prefill: {
          name: currentUser?.name || "",
          contact: verifiedPhone ? `+91${verifiedPhone}` : "",
        },
        theme: { color: "#e56b8b" },
        handler: async (response) => {
          const vRes = await fetch("/api/payments/verify", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              phone: verifiedPhone,
              sessionToken: verifiedToken,
              ...response,
            }),
          });
          const vData = await vRes.json();
          if (!vRes.ok) {
            showToast(vData.error || "Payment verification failed.");
          }
        },
      });
      rzp.open();
    } catch {
      showToast("Network error starting UPI payment.");
    }
  });
});

socket.on("wallet:updated", ({ balance }) => {
  if (currentUser) currentUser.balance = balance;
  updateCallerBalanceUI(balance);
  showToast(`Added coins! Balance: ₹${balance.toFixed(2)}`);
});

// Host toggle
toggleOnlineBtn.addEventListener("click", () => {
  if (!currentUser) return;
  socket.emit("host:toggle", { online: !currentUser.online });
});

// Hosts list
socket.on("hosts:update", (hosts) => {
  hostCount.textContent = `${hosts.length} online`;
  hostsList.innerHTML = "";
  if (hosts.length === 0) {
    hostsList.innerHTML = `<div class="glass-card center-text"><p class="muted">No hosts online yet. Open a second tab as Host to test!</p></div>`;
    return;
  }

  hosts.forEach((h) => {
    const row = document.createElement("div");
    row.className = "host-item";
    const avatarSrc = h.gender === "Male" ? "/images/host-2.jpg" : "/images/host-1.jpg";
    row.innerHTML = `
      <div class="host-left">
        <img src="${avatarSrc}" alt="${h.name}" class="host-avatar-img" />
        <div>
          <strong>${h.name}</strong>
          <div class="host-meta">${h.gender} &bull; ${h.language} &bull; ₹${h.ratePerMin}/min</div>
        </div>
      </div>
      <button class="btn ${h.inCall ? "glass-btn" : "neon-btn"}" ${h.inCall ? "disabled" : ""}>
        ${h.inCall ? "Busy" : "Call"}
      </button>
    `;
    const btn = row.querySelector("button");
    if (!h.inCall) {
      btn.addEventListener("click", () => {
        socket.emit("call:request", { hostId: h.id });
      });
    }
    hostsList.appendChild(row);
  });
});

// Random call
document.getElementById("randomCallBtn").addEventListener("click", () => {
  const genderFilter = document.getElementById("genderFilter").value;
  socket.emit("call:request", { genderFilter });
});

socket.on("call:ringing", ({ callId, peerName, ratePerMin }) => {
  pendingRingingCallId = callId;
  ringingText.textContent = `Calling ${peerName} (₹${ratePerMin}/min)...`;
  ringingBanner.classList.remove("hidden");
});

document.getElementById("cancelRingBtn").addEventListener("click", () => {
  if (pendingRingingCallId) {
    socket.emit("call:reject", { callId: pendingRingingCallId });
    ringingBanner.classList.add("hidden");
    pendingRingingCallId = null;
  }
});

socket.on("call:incoming", ({ callId, callerName, ratePerMin }) => {
  pendingIncomingCallId = callId;
  incomingText.textContent = `${callerName} is calling you (₹${ratePerMin}/min).`;
  incomingModal.classList.remove("hidden");
});

document.getElementById("acceptCallBtn").addEventListener("click", () => {
  if (!pendingIncomingCallId) return;
  socket.emit("call:accept", { callId: pendingIncomingCallId });
  incomingModal.classList.add("hidden");
  pendingIncomingCallId = null;
});

document.getElementById("rejectCallBtn").addEventListener("click", () => {
  if (!pendingIncomingCallId) return;
  socket.emit("call:reject", { callId: pendingIncomingCallId });
  incomingModal.classList.add("hidden");
  pendingIncomingCallId = null;
});

socket.on("call:error", ({ message }) => showToast(message));

// WebRTC Setup
async function setupWebRTC(peerId, isInitiator) {
  peerConnection = new RTCPeerConnection(rtcConfig);

  peerConnection.onicecandidate = (event) => {
    if (event.candidate) {
      socket.emit("webrtc:signal", { to: peerId, signal: { candidate: event.candidate } });
    }
  };

  peerConnection.ontrack = (event) => {
    remoteAudio.srcObject = event.streams[0];
  };

  try {
    localStream = await navigator.mediaDevices.getUserMedia({ audio: true, video: false });
    localStream.getTracks().forEach((track) => peerConnection.addTrack(track, localStream));
    document.getElementById("callStatus").textContent = "Live Audio + Chat";
  } catch {
    document.getElementById("callStatus").textContent = "Chat Only (Mic blocked)";
    showToast("Microphone unavailable — continuing in text chat mode.");
  }

  if (isInitiator) {
    const offer = await peerConnection.createOffer();
    await peerConnection.setLocalDescription(offer);
    socket.emit("webrtc:signal", { to: peerId, signal: { sdp: offer } });
  }
}

socket.on("webrtc:signal", async ({ from, signal }) => {
  if (!peerConnection) return;
  if (signal.sdp) {
    await peerConnection.setRemoteDescription(new RTCSessionDescription(signal.sdp));
    if (signal.sdp.type === "offer") {
      const answer = await peerConnection.createAnswer();
      await peerConnection.setLocalDescription(answer);
      socket.emit("webrtc:signal", { to: from, signal: { sdp: answer } });
    }
  } else if (signal.candidate) {
    await peerConnection.addIceCandidate(new RTCIceCandidate(signal.candidate));
  }
});

async function setupAgoraAudio(agora) {
  agoraClient = AgoraRTC.createClient({ mode: "rtc", codec: "vp8" });
  agoraClient.on("user-published", async (user, mediaType) => {
    await agoraClient.subscribe(user, mediaType);
    if (mediaType === "audio") {
      user.audioTrack.play();
    }
  });
  await agoraClient.join(agora.appId, agora.channel, agora.token, agora.uid);
  try {
    agoraLocalTrack = await AgoraRTC.createMicrophoneAudioTrack();
    await agoraClient.publish([agoraLocalTrack]);
    document.getElementById("callStatus").textContent = "Live HD Audio (IP Protected) + Chat";
  } catch {
    document.getElementById("callStatus").textContent = "Chat Only (Mic blocked)";
    showToast("Microphone unavailable — continuing in text chat mode.");
  }
}

socket.on("call:started", async ({ callId, role, peerId, peerName, ratePerMin, agora }) => {
  if (bgMusic && !bgMusic.paused) {
    bgMusic.pause();
    musicToggleBtn?.classList.remove("playing");
    if (musicToggleBtn) musicToggleBtn.textContent = "🎵 Vibe Music";
  }
  ringingBanner.classList.add("hidden");
  incomingModal.classList.add("hidden");
  pendingRingingCallId = null;
  pendingIncomingCallId = null;

  activeCall = { callId, peerId, role };
  chatMessages.innerHTML = "";
  document.getElementById("callPeerName").textContent = `${peerName} (₹${ratePerMin}/min)`;
  document.getElementById("callTimer").textContent = "00:00";
  document.getElementById("callMoney").textContent = "₹0.00";
  callView.classList.remove("hidden");

  if (agora && window.AgoraRTC) {
    await setupAgoraAudio(agora);
  } else {
    await setupWebRTC(peerId, role === "caller");
  }
});

socket.on("call:tick", (data) => {
  document.getElementById("callTimer").textContent = formatTime(data.elapsedSec);
  if (activeCall?.role === "caller") {
    document.getElementById("callMoney").textContent = `-₹${data.totalCharged.toFixed(2)}`;
    updateCallerBalanceUI(data.balance);
  } else {
    document.getElementById("callMoney").textContent = `+₹${data.hostEarned.toFixed(2)}`;
    hostEarnings.textContent = `₹${data.earnings.toFixed(2)}`;
  }
});

function cleanupCallUI() {
  if (agoraLocalTrack) {
    agoraLocalTrack.stop();
    agoraLocalTrack.close();
    agoraLocalTrack = null;
  }
  if (agoraClient) {
    agoraClient.leave().catch(() => {});
    agoraClient = null;
  }
  if (peerConnection) {
    peerConnection.close();
    peerConnection = null;
  }
  if (localStream) {
    localStream.getTracks().forEach((t) => t.stop());
    localStream = null;
  }
  activeCall = null;
  isMuted = false;
  document.getElementById("muteBtn").textContent = "Mute Mic";
  callView.classList.add("hidden");
  ringingBanner.classList.add("hidden");
  incomingModal.classList.add("hidden");
}

document.getElementById("endCallBtn").addEventListener("click", () => {
  if (activeCall) socket.emit("call:end", { callId: activeCall.callId });
});

document.getElementById("muteBtn").addEventListener("click", () => {
  isMuted = !isMuted;
  if (agoraLocalTrack) {
    agoraLocalTrack.setMuted(isMuted);
  } else if (localStream) {
    localStream.getAudioTracks().forEach((t) => (t.enabled = !isMuted));
  }
  document.getElementById("muteBtn").textContent = isMuted ? "Unmute Mic" : "Mute Mic";
});

socket.on("call:ended", ({ reason, durationSec, totalCharged, hostEarned, balance, earnings }) => {
  cleanupCallUI();
  if (typeof balance === "number") updateCallerBalanceUI(balance);
  if (typeof earnings === "number") hostEarnings.textContent = `₹${earnings.toFixed(2)}`;
  const summary =
    typeof totalCharged === "number"
      ? `Call ended • ${formatTime(durationSec)} • Charged ₹${totalCharged.toFixed(2)}`
      : `Call ended • ${formatTime(durationSec)} • Earned ₹${(hostEarned || 0).toFixed(2)}`;
  showToast(summary);
});

// Text chat
document.getElementById("chatForm").addEventListener("submit", (e) => {
  e.preventDefault();
  const input = document.getElementById("chatInput");
  if (!activeCall || !input.value.trim()) return;
  socket.emit("chat:message", { callId: activeCall.callId, text: input.value });
  input.value = "";
});

socket.on("chat:message", ({ senderId, senderName, text, timestamp }) => {
  const div = document.createElement("div");
  div.className = `msg ${senderId === socket.id ? "self" : ""}`;
  div.innerHTML = `
    <div class="msg-meta">${senderName} &bull; ${timestamp}</div>
    <div></div>
  `;
  div.querySelector("div:last-child").textContent = text;
  chatMessages.appendChild(div);
  chatMessages.scrollTop = chatMessages.scrollHeight;
});
