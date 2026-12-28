let strangerSignedToken = "";
try {
  strangerSignedToken = localStorage.getItem("kc_stranger_token") || "";
} catch {
  strangerSignedToken = "";
}
const socket = io({ auth: { strangerToken: strangerSignedToken } });

async function ensureStrangerToken() {
  try {
    const headers = strangerSignedToken ? { "x-stranger-token": strangerSignedToken } : {};
    const res = await fetch("/api/stranger/token", { headers });
    if (!res.ok) return;
    const data = await res.json();
    if (data && data.token && data.token !== strangerSignedToken) {
      strangerSignedToken = data.token;
      localStorage.setItem("kc_stranger_token", strangerSignedToken);
      socket.auth = { strangerToken: strangerSignedToken };
      socket.emit("stranger:bind", { token: strangerSignedToken });
    } else if (strangerSignedToken) {
      socket.emit("stranger:bind", { token: strangerSignedToken });
    }
  } catch {}
}
ensureStrangerToken();

let currentUser = null;
let selectedRole = "caller";
let activeCall = null;
let peerConnection = null;
let localStream = null;
let agoraClient = null;
let agoraLocalTrack = null;
let agoraRemoteTrack = null;
let isMuted = false;
let pendingIncomingCallId = null;
let pendingRingingCallId = null;
let deferredInstallPrompt = null;
let pendingIceCandidates = [];
let preInitSignals = [];
let remoteDescriptionReady = false;
let rtcLocalMediaPromise = null;
let rtcInitPromise = null;
let rtcSignalQueue = Promise.resolve();
let iceRestartAttempted = false;
let iceRestartTimer = null;
let rtcDiagTimer = null;
let prewarmedMicPromise = null;
let prewarmedStream = null;
let gatheredCandTypes = new Set();
let rtcHasTurnRelay = false;
let callMediaReported = false;
let callAudioLive = false;
let wasDisconnected = false;
let callRequestInFlight = false;
let callRequestResetTimer = null;
let pendingCallBtn = null;
let pendingCallBtnLabel = "";
let callTimerInterval = null;
let callTimerAnchorMs = null;

const rtcConfig = {
  iceServers: [
    { urls: "stun:stun.l.google.com:19302" },
    { urls: "stun:stun1.l.google.com:19302" },
    { urls: "stun:stun.cloudflare.com:3478" },
  ],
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
const hostPinInput = document.getElementById("hostPinInput");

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

// Landing page renders immediately (no blocking splash screen delay)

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
    body: "<p><strong>1. Eligibility:</strong> You must be at least 18 years old to use Kochi Connect (operated by Assist’R).</p><p><strong>2. Strictly SFW Community:</strong> Kochi Connect is a friendly 1-on-1 voice and chat platform. Escort services, sexual services, and explicit or adult content are strictly prohibited. Harassment, hate speech, nudity, or sexual solicitation results in an immediate ban.</p><p><strong>3. Pay-Per-Minute Billing &amp; Wallet Credits:</strong> Wallet credits are closed-loop service credits that are non-transferable, non-withdrawable, and usable only for eligible Kochi Connect services. Callers pay ₹10/minute from their prepaid wallet; hosts earn 40% (₹4/minute) for eligible billable call duration.</p>",
  },
  privacy: {
    title: "Privacy Policy",
    body: "<p><strong>1. Data Fiduciary (Assist’R):</strong> Assist’R, operating Kochi Connect, collects only the data needed to run the service safely under India's DPDP Act, 2023.</p><p><strong>2. Audio Privacy:</strong> Calls are private 1-on-1 sessions. We do not sell your personal contact details to third parties.</p><p><strong>3. Blocking:</strong> Blocked users cannot match with or call you again.</p>",
  },
  refund: {
    title: "Refund & Cancellation Policy",
    body: "<p><strong>1. Prepaid Wallet Credits:</strong> Wallet packs on Kochi Connect (operated by Assist’R) are closed-loop service credits that are non-transferable, non-withdrawable, and usable only for eligible Kochi Connect services. If a payment is debited by your bank/UPI without crediting coins, it is automatically reversed within 5–7 business days.</p><p><strong>2. Call Drops:</strong> Billing stops the moment a call disconnects; failed audio connections incur ₹0.00.</p>",
  },
  safety: {
    title: "18+ Safety & Quick Guidelines",
    body: "<p><strong>Platform &amp; Eligibility:</strong> Kochi Connect (operated by <strong>Assist’R</strong>) is strictly for adults aged <strong>18+</strong>.</p><p><strong>Zero Tolerance for Prohibited Services:</strong> Escort services, sexual services, and explicit or adult content are strictly prohibited. Use the in-call <em>Report / Block</em> button anytime to immediately disconnect and block an abusive user.</p><p><strong>Wallet Credits:</strong> Prepaid wallet packs are closed-loop service credits that are non-transferable, non-withdrawable, and usable only for eligible Kochi Connect services (₹10/min standard call rate; ₹0.00 for failed audio).</p><p><strong>Grievance Support (Kochi):</strong> Contact <em>grievance@kochiconnect.in</em> for urgent takedowns, refund disputes, or account appeals.</p>",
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
const strangerReportBtn = document.getElementById("strangerReportBtn");

function addStrangerSystem(text) {
  const div = document.createElement("div");
  div.className = "s-sys";
  div.textContent = text;
  strangerMessages.appendChild(div);
  strangerMessages.scrollTop = strangerMessages.scrollHeight;
}

async function openStrangerChat() {
  await ensureStrangerToken();
  strangerMessages.innerHTML = "";
  strangerInput.disabled = true;
  strangerSendBtn.disabled = true;
  strangerReportBtn?.classList.add("hidden");
  strangerModal.classList.remove("hidden");
  socket.emit("stranger:find");
}

function closeStrangerChat() {
  socket.emit("stranger:stop");
  strangerReportBtn?.classList.add("hidden");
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
  strangerReportBtn?.classList.add("hidden");
  socket.emit("stranger:ai_start");
});

document.getElementById("nextStrangerBtn")?.addEventListener("click", () => {
  strangerMessages.innerHTML = "";
  strangerInput.disabled = true;
  strangerSendBtn.disabled = true;
  strangerReportBtn?.classList.add("hidden");
  socket.emit("stranger:find");
});

strangerReportBtn?.addEventListener("click", () => {
  strangerReportBtn.classList.add("hidden");
  strangerInput.disabled = true;
  strangerSendBtn.disabled = true;
  socket.emit("stranger:report", { reason: "Inappropriate stranger chat behavior", blockUser: true });
  addStrangerSystem("Reported and blocked this user. Tap 'Next Stranger' to match someone new.");
});

let aiSuggestTimer = null;

socket.on("stranger:waiting", () => {
  strangerReportBtn?.classList.add("hidden");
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
  strangerReportBtn?.classList.toggle("hidden", Boolean(meta.isAiBuddy));
  strangerInput.focus();
  addStrangerSystem(
    meta.isAiBuddy
      ? "Chatting with Kochi AI Buddy (Automated Bot — Free). Tap 'Next Stranger' anytime to look for a real person!"
      : "You are now chatting with a random Stranger. Say hi!"
  );
});

socket.on("stranger:left", () => {
  strangerReportBtn?.classList.add("hidden");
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

socket.on("stranger:msg_blocked", ({ message }) => {
  if (!message) return;
  showToast(message);
  addStrangerSystem(`⚠️ ${message}`);
});

socket.on("stranger:msg", ({ self, isAiBuddy, text, timestamp }) => {
  const div = document.createElement("div");
  div.className = `s-msg ${self ? "self" : ""}`;
  const meta = document.createElement("div");
  meta.className = "msg-meta";
  const senderLabel = self ? "You" : isAiBuddy ? "AI Buddy (Bot)" : "Stranger";
  meta.textContent = `${senderLabel} • ${timestamp}`;
  const body = document.createElement("div");
  body.textContent = text;
  div.appendChild(meta);
  div.appendChild(body);
  strangerMessages.appendChild(div);
  strangerMessages.scrollTop = strangerMessages.scrollHeight;
});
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
      hostPin: hostPinInput ? hostPinInput.value : "",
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
    const ageConfirmEl = document.getElementById("ageConfirm");
    if (!ageConfirmEl?.checked) {
      showToast("Please accept the 18+ & DPDP Privacy Policy consent box to continue.");
      return;
    }
    const otp = otpInput.value.trim();
    if (!otp) {
      showToast("Click 'Send OTP' and enter the 6-digit OTP first.");
      return;
    }
    try {
      const res = await fetch("/api/auth/verify-otp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          phone: enteredPhone,
          otp,
          name: nameInput.value.trim(),
          dpdpConsent: true,
          consentVersion: "2026-12-23",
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
    } catch {
      showToast("Network error verifying OTP. Try again.");
      return;
    }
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

socket.on("register:error", ({ message }) => {
  showToast(message);
  if (message && message.includes("verify your 10-digit")) {
    verifiedToken = "";
    localStorage.removeItem("kc_token");
    otpBox?.classList.remove("hidden");
  }
});
socket.on("session:replaced", ({ message }) => {
  showToast(message || "Session opened in another tab.");
  setTimeout(() => window.location.reload(), 1500);
});

socket.on("user:registered", (user) => {
  currentUser = user;
  setupView.classList.add("hidden");
  joinModal.classList.add("hidden");
  floatingHookEl?.classList.add("hidden");
  appShell.classList.remove("hidden");
  userBadge.textContent = `${user.name} • ${user.role.toUpperCase()}`;
  userBadge.classList.remove("hidden");
  document.getElementById("signOutBtn")?.classList.remove("hidden");

  if (user.role === "caller") {
    callerView.classList.remove("hidden");
    updateCallerBalanceUI(user.balance);
    const profInput = document.getElementById("profileNameInput");
    if (profInput) profInput.value = user.name || "";
    if (typeof loadCallerHistory === "function") loadCallerHistory();
    if (typeof loadSupportTickets === "function") loadSupportTickets("caller");
  } else {
    hostView.classList.remove("hidden");
    hostEarnings.textContent = `₹${user.earnings.toFixed(2)}`;
    hostRateInfo.textContent = `Rate: ₹${user.ratePerMin}/min`;
    hostStatusPill.textContent = user.online ? "Online" : "Offline";
    hostStatusPill.classList.toggle("offline", !user.online);
    toggleOnlineBtn.textContent = user.online ? "Go Offline" : "Go Online";
    const upiInput = document.getElementById("hostUpiInput");
    if (upiInput && user.upiId) upiInput.value = user.upiId;
    socket.emit("host:get_history");
    if (typeof loadSupportTickets === "function") loadSupportTickets("host");
  }
});

// Host UPI Save
document.getElementById("upiForm")?.addEventListener("submit", (e) => {
  e.preventDefault();
  const upiId = document.getElementById("hostUpiInput").value.trim();
  socket.emit("host:update_upi", { upiId });
});
socket.on("host:upi_saved", () => showToast("Private UPI ID saved for payouts!"));
socket.on("host:upi_error", ({ message }) => showToast(message || "Invalid UPI ID."));

// ============================================================
// CUSTOMER & HOST SUPPORT TICKETS (HELP & SUPPORT + MY TICKETS)
// ============================================================
const SUPPORT_CATEGORY_LABELS = {
  billing_wallet: "Wallet & Billing",
  refund_review: "Refund Review",
  safety_complaint: "Safety Complaint",
  technical_audio: "Audio / Technical",
  host_earnings: "Host Earnings / Payout",
  privacy_dpdp: "Privacy / DPDP",
  other: "Other",
};

const SUPPORT_STATUS_LABELS = {
  open: "Open",
  in_progress: "In Progress",
  resolved: "Resolved",
};

function getSupportAuthHeaders(role) {
  if (role === "host") {
    if (!currentUser || currentUser.role !== "host" || !currentUser.hostSupportToken) return null;
    return {
      "Content-Type": "application/json",
      "x-host-code": currentUser.hostCode || "",
      "x-host-token": currentUser.hostSupportToken || "",
    };
  }
  const phone = localStorage.getItem("kc_phone") || "";
  const token = localStorage.getItem("kc_session") || "";
  if (!phone || !token) return null;
  return {
    "Content-Type": "application/json",
    "x-caller-phone": phone,
    "x-session-token": token,
  };
}

function renderSupportTicketsList(containerId, tickets) {
  const el = document.getElementById(containerId);
  if (!el) return;
  el.textContent = "";
  if (!Array.isArray(tickets) || tickets.length === 0) {
    const p = document.createElement("p");
    p.className = "muted small";
    p.textContent = "No support tickets submitted yet.";
    el.appendChild(p);
    return;
  }
  tickets.forEach((t) => {
    const card = document.createElement("div");
    card.style.cssText =
      "padding:10px 12px;border-radius:12px;border:1px solid rgba(255,255,255,0.12);background:rgba(255,255,255,0.03);margin-bottom:8px;";

    const head = document.createElement("div");
    head.style.cssText = "display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;";

    const title = document.createElement("strong");
    title.style.fontSize = "0.86rem";
    title.textContent = `${t.ticketCode} • ${t.subject}`;
    head.appendChild(title);

    const badge = document.createElement("span");
    badge.className = "status-pill";
    badge.style.cssText =
      t.status === "resolved"
        ? "font-size:0.72rem;padding:2px 8px;background:rgba(16,185,129,0.2);color:#a7f3d0;"
        : t.status === "in_progress"
        ? "font-size:0.72rem;padding:2px 8px;background:rgba(59,130,246,0.2);color:#bfdbfe;"
        : "font-size:0.72rem;padding:2px 8px;background:rgba(251,191,36,0.2);color:#fde68a;";
    badge.textContent = SUPPORT_STATUS_LABELS[t.status] || t.status;
    head.appendChild(badge);
    card.appendChild(head);

    const meta = document.createElement("p");
    meta.className = "muted small";
    meta.style.margin = "4px 0 0";
    const catLabel = SUPPORT_CATEGORY_LABELS[t.category] || t.category;
    const when = t.createdAt ? new Date(t.createdAt).toLocaleString() : "";
    meta.textContent = `${catLabel}${t.relatedRef ? ` • Ref: ${t.relatedRef}` : ""}${when ? ` • ${when}` : ""}`;
    card.appendChild(meta);

    const desc = document.createElement("p");
    desc.className = "small";
    desc.style.cssText = "margin:6px 0 0;opacity:0.9;white-space:pre-wrap;word-break:break-word;";
    desc.textContent = t.description;
    card.appendChild(desc);

    if (t.adminReply) {
      const replyBox = document.createElement("div");
      replyBox.style.cssText =
        "margin-top:8px;padding:8px 10px;border-radius:10px;background:rgba(16,185,129,0.1);border:1px solid rgba(16,185,129,0.28);";
      const rLabel = document.createElement("strong");
      rLabel.className = "small";
      rLabel.textContent = "Support Reply: ";
      const rText = document.createElement("span");
      rText.className = "small";
      rText.textContent = t.adminReply;
      replyBox.appendChild(rLabel);
      replyBox.appendChild(rText);
      card.appendChild(replyBox);
    }
    el.appendChild(card);
  });
}

async function loadSupportTickets(role) {
  const headers = getSupportAuthHeaders(role);
  const containerId = role === "host" ? "hostTicketsList" : "callerTicketsList";
  if (!headers) return;
  try {
    const res = await fetch("/api/support/tickets", { headers });
    if (!res.ok) return;
    const data = await res.json();
    renderSupportTicketsList(containerId, data.tickets || []);
  } catch {}
}

function bindSupportForm(role, formId, catId, subjId, refId, descId, btnId) {
  const form = document.getElementById(formId);
  if (!form) return;
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const headers = getSupportAuthHeaders(role);
    if (!headers) {
      showToast("Please sign in again to submit a support ticket.");
      return;
    }
    const btn = document.getElementById(btnId);
    if (btn) btn.disabled = true;
    try {
      const res = await fetch("/api/support/tickets", {
        method: "POST",
        headers,
        body: JSON.stringify({
          category: document.getElementById(catId)?.value || "other",
          subject: document.getElementById(subjId)?.value.trim() || "",
          relatedRef: document.getElementById(refId)?.value.trim() || "",
          description: document.getElementById(descId)?.value.trim() || "",
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showToast(data.error || "Could not submit support ticket.");
        return;
      }
      form.reset();
      showToast(`Ticket ${data.ticket?.ticketCode || ""} submitted. Check My Tickets for updates.`);
      loadSupportTickets(role);
    } catch {
      showToast("Network error while submitting ticket.");
    } finally {
      if (btn) btn.disabled = false;
    }
  });
}

bindSupportForm("caller", "callerSupportForm", "callerSupportCategory", "callerSupportSubject", "callerSupportRef", "callerSupportDesc", "callerSupportSubmitBtn");
bindSupportForm("host", "hostSupportForm", "hostSupportCategory", "hostSupportSubject", "hostSupportRef", "hostSupportDesc", "hostSupportSubmitBtn");
document.getElementById("refreshCallerTicketsBtn")?.addEventListener("click", () => loadSupportTickets("caller"));
document.getElementById("refreshHostTicketsBtn")?.addEventListener("click", () => loadSupportTickets("host"));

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
          } else if (typeof vData.balance === "number") {
            if (currentUser) currentUser.balance = vData.balance;
            updateCallerBalanceUI(vData.balance);
            if (vData.alreadyCredited) {
              showToast(`Payment confirmed! Balance: ₹${vData.balance.toFixed(2)}`);
            }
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
  const count = Array.isArray(hosts) ? hosts.length : 0;
  hostCount.textContent = `${count} online`;
  const landingLiveEl = document.getElementById("landingLiveHostStatus");
  if (landingLiveEl) {
    landingLiveEl.textContent = count > 0
      ? `${count} verified ${count === 1 ? "host" : "hosts"} online now`
      : "0 hosts online right now";
  }
  hostsList.innerHTML = "";
  if (count === 0) {
    hostsList.innerHTML = `<div class="glass-card center-text"><p class="muted">No hosts are online right now. Please check back shortly or try Free Stranger Chat.</p></div>`;
    return;
  }

  hosts.forEach((h) => {
    const row = document.createElement("div");
    row.className = "host-item";
    const avatarSrc = h.gender === "Male" ? "/images/host-2.jpg" : "/images/host-1.jpg";

    const left = document.createElement("div");
    left.className = "host-left";
    const img = document.createElement("img");
    img.src = avatarSrc;
    img.alt = String(h.name || "Host");
    img.className = "host-avatar-img";
    const info = document.createElement("div");
    const nameEl = document.createElement("strong");
    nameEl.textContent = String(h.name || "Host");
    const metaEl = document.createElement("div");
    metaEl.className = "host-meta";
    metaEl.textContent = `${h.gender} • ${h.language} • ₹${h.ratePerMin}/min`;
    info.appendChild(nameEl);
    info.appendChild(metaEl);
    left.appendChild(img);
    left.appendChild(info);

    const btn = document.createElement("button");
    btn.className = `btn ${h.inCall ? "glass-btn" : "neon-btn"}`;
    btn.disabled = Boolean(h.inCall);
    btn.textContent = h.inCall ? "Busy" : "Call";
    if (!h.inCall) {
      btn.addEventListener("click", () => {
        initiateCallRequest({ hostId: h.id }, btn, "Call");
      });
    }

    row.appendChild(left);
    row.appendChild(btn);
    hostsList.appendChild(row);
  });
});

function clearPendingCallRequest() {
  callRequestInFlight = false;
  if (callRequestResetTimer) {
    clearTimeout(callRequestResetTimer);
    callRequestResetTimer = null;
  }
  if (pendingCallBtn) {
    pendingCallBtn.disabled = false;
    pendingCallBtn.textContent = pendingCallBtnLabel || "Call";
    pendingCallBtn = null;
    pendingCallBtnLabel = "";
  }
}

function initiateCallRequest(payload, btnEl, defaultLabel) {
  if (callRequestInFlight || activeCall || pendingRingingCallId) {
    showToast("Call request already in progress...");
    return;
  }
  if (!socket.connected) {
    showToast("Reconnecting to server — please wait a second and tap Call again.");
    try { socket.connect(); } catch {}
    return;
  }
  callRequestInFlight = true;
  if (btnEl) {
    pendingCallBtn = btnEl;
    pendingCallBtnLabel = defaultLabel || btnEl.textContent || "Call";
    btnEl.disabled = true;
    btnEl.textContent = "Connecting...";
  }
  callRequestResetTimer = setTimeout(() => {
    if (callRequestInFlight) {
      clearPendingCallRequest();
      showToast("Call request timed out — please tap Call again.");
    }
  }, 8000);
  prepareCallAudioGesture();
  socket.emit("call:request", payload);
}

// Random call
document.getElementById("randomCallBtn").addEventListener("click", (e) => {
  const genderFilter = document.getElementById("genderFilter").value;
  initiateCallRequest({ genderFilter }, e.currentTarget, "Call Now");
});

socket.on("call:ringing", ({ callId, peerName, ratePerMin }) => {
  clearPendingCallRequest();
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
  releaseUnusedPrewarmedMic();
});

socket.on("call:incoming", ({ callId, callerName, ratePerMin }) => {
  pendingIncomingCallId = callId;
  incomingText.textContent = `${callerName} is calling you (₹${ratePerMin}/min).`;
  incomingModal.classList.remove("hidden");
});

document.getElementById("acceptCallBtn").addEventListener("click", () => {
  if (!pendingIncomingCallId) return;
  prepareCallAudioGesture();
  socket.emit("call:accept", { callId: pendingIncomingCallId });
  incomingModal.classList.add("hidden");
  pendingIncomingCallId = null;
});

document.getElementById("rejectCallBtn").addEventListener("click", () => {
  if (!pendingIncomingCallId) return;
  socket.emit("call:reject", { callId: pendingIncomingCallId });
  incomingModal.classList.add("hidden");
  pendingIncomingCallId = null;
  releaseUnusedPrewarmedMic();
});

socket.on("call:error", ({ code, message }) => {
  clearPendingCallRequest();
  showToast(message || "Unable to start call.");
  if (code === "session_not_registered" && currentUser?.role === "caller" && verifiedPhone && verifiedToken && socket.connected) {
    socket.emit("user:register", {
      role: "caller",
      phone: verifiedPhone,
      sessionToken: verifiedToken,
      name: currentUser.name,
      gender: currentUser.gender || "Any",
      language: currentUser.language || "Malayalam / English",
    });
  }
});

const callStatusEl = document.getElementById("callStatus");
const enableAudioBtn = document.getElementById("enableAudioBtn");

function setCallStatus(text) {
  if (callStatusEl) callStatusEl.textContent = text;
}

function showEnableAudioPrompt() {
  enableAudioBtn?.classList.remove("hidden");
}

function hideEnableAudioPrompt() {
  enableAudioBtn?.classList.add("hidden");
}

enableAudioBtn?.addEventListener("click", async () => {
  try {
    if (agoraRemoteTrack) agoraRemoteTrack.play();
    if (remoteAudio && remoteAudio.srcObject) await remoteAudio.play();
    hideEnableAudioPrompt();
  } catch {
    showToast("Tap Enable Audio again or check browser sound permissions.");
  }
});

function emitCallDiag(step, detail = "") {
  const ice = peerConnection?.iceConnectionState || "none";
  const conn = peerConnection?.connectionState || "none";
  console.info(`[RTC:${step}] ice=${ice} conn=${conn} ${detail}`);
  if (activeCall?.callId) {
    socket.emit("call:diag", {
      callId: activeCall.callId,
      step,
      ice,
      conn,
      detail: String(detail || "").slice(0, 80),
    });
  }
}

function unlockRemoteAudioGesture() {
  if (!remoteAudio || remoteAudio.srcObject) return;
  try {
    remoteAudio.muted = true;
    const p = remoteAudio.play();
    if (p && typeof p.then === "function") {
      p.then(() => {
        if (!remoteAudio.srcObject) {
          remoteAudio.pause();
          remoteAudio.muted = false;
        }
      }).catch(() => {
        remoteAudio.muted = false;
      });
    } else {
      remoteAudio.muted = false;
    }
  } catch {
    if (remoteAudio) remoteAudio.muted = false;
  }
}

function prewarmMicGesture() {
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) return null;
  if (prewarmedStream && prewarmedStream.getTracks().some((t) => t.readyState === "live")) {
    return Promise.resolve(prewarmedStream);
  }
  if (prewarmedMicPromise) return prewarmedMicPromise;
  prewarmedMicPromise = navigator.mediaDevices
    .getUserMedia({
      audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
      video: false,
    })
    .then((stream) => {
      prewarmedStream = stream;
      return stream;
    })
    .catch((err) => {
      console.warn("[RTC] Mic pre-warm error:", err?.name || err?.message || err);
      prewarmedMicPromise = null;
      return null;
    });
  return prewarmedMicPromise;
}

function prepareCallAudioGesture() {
  unlockRemoteAudioGesture();
  prewarmMicGesture();
}

function releaseUnusedPrewarmedMic() {
  if (prewarmedStream && prewarmedStream !== localStream) {
    prewarmedStream.getTracks().forEach((t) => t.stop());
  }
  prewarmedStream = null;
  prewarmedMicPromise = null;
}

function notifyServerMediaReady(transport, hasMic) {
  if (!activeCall || callMediaReported) return;
  callMediaReported = true;
  emitCallDiag("media_ready_sent", `tx=${transport};mic=${Boolean(hasMic)}`);
  socket.emit("call:media_ready", {
    callId: activeCall.callId,
    transport,
    hasMic: Boolean(hasMic),
  });
}

async function flushIceCandidates() {
  if (!peerConnection || !remoteDescriptionReady || pendingIceCandidates.length === 0) return;
  const queued = pendingIceCandidates.splice(0, pendingIceCandidates.length);
  for (const cand of queued) {
    try {
      await peerConnection.addIceCandidate(new RTCIceCandidate(cand));
    } catch (err) {
      console.warn("[RTC] Ignored buffered ICE error:", err?.message || err);
    }
  }
}

async function triggerIceRestart(peerId, reason = "ice_restart") {
  if (!peerConnection || !activeCall || activeCall.role !== "caller" || iceRestartAttempted) return;
  iceRestartAttempted = true;
  emitCallDiag("ice_restart", reason);
  setCallStatus("Reconnecting audio...");
  try {
    const offer = await peerConnection.createOffer({ iceRestart: true });
    await peerConnection.setLocalDescription(offer);
    socket.emit("webrtc:signal", {
      to: peerId,
      signal: { sdp: { type: offer.type, sdp: offer.sdp } },
    });
  } catch (err) {
    emitCallDiag("ice_restart_err", err?.message || "failed");
    if (activeCall) socket.emit("call:media_failed", { callId: activeCall.callId, reason: "ice_restart_failed" });
  }
}

async function handleRtcSignalMessage(from, signal) {
  if (!peerConnection || !activeCall || from !== activeCall.peerId) return;

  if (signal.sdp) {
    if (rtcLocalMediaPromise) {
      await Promise.race([rtcLocalMediaPromise.catch(() => {}), new Promise((r) => setTimeout(r, 1500))]);
    }
    if (!peerConnection || !activeCall) return;
    try {
      const offerCollision = signal.sdp.type === "offer" && peerConnection.signalingState !== "stable";
      if (offerCollision) {
        if (activeCall.role === "caller") {
          emitCallDiag("sdp_glare_ignored", peerConnection.signalingState);
          return;
        }
        await peerConnection.setLocalDescription({ type: "rollback" });
      }
      await peerConnection.setRemoteDescription(new RTCSessionDescription(signal.sdp));
      remoteDescriptionReady = true;
      await flushIceCandidates();
      if (signal.sdp.type === "offer") {
        const answer = await peerConnection.createAnswer();
        await peerConnection.setLocalDescription(answer);
        emitCallDiag("sdp_answer_sent", `mic=${Boolean(localStream)}`);
        socket.emit("webrtc:signal", {
          to: from,
          signal: { sdp: { type: answer.type, sdp: answer.sdp } },
        });
      } else {
        emitCallDiag("sdp_answer_applied", "");
      }
    } catch (err) {
      console.error("[RTC] Signaling error:", err);
      emitCallDiag("sdp_error", err?.name || err?.message || "sdp_error");
      setCallStatus("Audio signaling error");
    }
  } else if (signal.candidate) {
    if (!remoteDescriptionReady) {
      pendingIceCandidates.push(signal.candidate);
    } else {
      try {
        await peerConnection.addIceCandidate(new RTCIceCandidate(signal.candidate));
      } catch (err) {
        console.warn("[RTC] addIceCandidate warning:", err?.message || err);
      }
    }
  }
}

// WebRTC Setup (gesture-friendly mic prewarm, non-blocking SDP/ICE via transceiver+replaceTrack)
async function setupWebRTC(peerId, isInitiator, iceServers) {
  pendingIceCandidates = [];
  remoteDescriptionReady = false;
  iceRestartAttempted = false;
  gatheredCandTypes = new Set();
  clearTimeout(iceRestartTimer);
  clearTimeout(rtcDiagTimer);

  const effectiveIceServers = Array.isArray(iceServers) && iceServers.length > 0 ? iceServers : rtcConfig.iceServers;
  rtcHasTurnRelay = effectiveIceServers.some((s) => String(s.urls).includes("turn:") || String(s.urls).includes("turns:"));

  const pc = new RTCPeerConnection({ iceServers: effectiveIceServers });
  peerConnection = pc;
  emitCallDiag("webrtc_init", `initiator=${isInitiator};turn=${rtcHasTurnRelay}`);

  pc.onicecandidate = (event) => {
    if (event.candidate && activeCall) {
      const cType = event.candidate.type || (event.candidate.candidate || "").split(" ")[7] || "unk";
      gatheredCandTypes.add(cType);
      socket.emit("webrtc:signal", {
        to: peerId,
        signal: {
          candidate: {
            candidate: event.candidate.candidate,
            sdpMid: event.candidate.sdpMid,
            sdpMLineIndex: event.candidate.sdpMLineIndex,
            usernameFragment: event.candidate.usernameFragment,
          },
        },
      });
    }
  };

  pc.onicecandidateerror = (event) => {
    if (event && event.errorCode && event.errorCode !== 701) {
      console.warn("[RTC] ICE candidate error:", event.url, event.errorCode, event.errorText);
    }
  };

  pc.ontrack = async (event) => {
    const stream = event.streams && event.streams[0] ? event.streams[0] : new MediaStream([event.track]);
    remoteAudio.srcObject = stream;
    remoteAudio.muted = false;
    emitCallDiag("remote_track", `streams=${event.streams?.length || 0}`);
    try {
      await remoteAudio.play();
      hideEnableAudioPrompt();
    } catch (err) {
      console.warn("[RTC] Autoplay blocked on remoteAudio:", err?.name || err?.message);
      showEnableAudioPrompt();
    }
  };

  const evaluateRtcConnection = () => {
    if (peerConnection !== pc || !activeCall) return;
    const ice = pc.iceConnectionState;
    const conn = pc.connectionState;
    if (ice === "connected" || ice === "completed" || conn === "connected") {
      clearTimeout(iceRestartTimer);
      clearTimeout(rtcDiagTimer);
      iceRestartTimer = null;
      rtcDiagTimer = null;
      notifyServerMediaReady("webrtc", Boolean(localStream));
      setCallStatus(
        callAudioLive
          ? (localStream ? "Live Audio + Chat" : "Receive-Only Audio + Chat")
          : "Audio connected — syncing peer..."
      );
    } else if (ice === "checking" || conn === "connecting") {
      if (!callMediaReported && !callAudioLive) {
        setCallStatus("Connecting audio route...");
      }
      if (!rtcDiagTimer) {
        rtcDiagTimer = setTimeout(() => {
          rtcDiagTimer = null;
          if (peerConnection === pc && activeCall && !callMediaReported && !callAudioLive) {
            const cands = [...gatheredCandTypes].join(",") || "none";
            emitCallDiag("ice_slow_8s", `cands=${cands};turn=${rtcHasTurnRelay}`);
            if (!rtcHasTurnRelay && !gatheredCandTypes.has("relay")) {
              setCallStatus("Trying direct audio (no TURN relay)...");
            }
            if (isInitiator && !iceRestartAttempted) {
              triggerIceRestart(peerId, "checking_timeout_retry");
            }
          }
        }, 8000);
      }
    } else if (ice === "disconnected" || conn === "disconnected") {
      emitCallDiag("ice_disconnected", `cands=${[...gatheredCandTypes].join(",")}`);
      setCallStatus("Reconnecting audio...");
      if (!iceRestartTimer) {
        iceRestartTimer = setTimeout(() => {
          iceRestartTimer = null;
          if (peerConnection === pc && (pc.iceConnectionState === "disconnected" || pc.iceConnectionState === "failed")) {
            triggerIceRestart(peerId, "disconnected_4s");
          }
        }, 4000);
      }
    } else if (ice === "failed" || conn === "failed") {
      clearTimeout(iceRestartTimer);
      clearTimeout(rtcDiagTimer);
      iceRestartTimer = null;
      rtcDiagTimer = null;
      emitCallDiag("ice_failed", `cands=${[...gatheredCandTypes].join(",")};turn=${rtcHasTurnRelay}`);
      if (!iceRestartAttempted && isInitiator) {
        triggerIceRestart(peerId, "ice_failed");
      } else {
        setCallStatus("Audio connection failed");
        socket.emit("call:media_failed", { callId: activeCall.callId, reason: `ice_failed_turn_${rtcHasTurnRelay}` });
      }
    }
  };

  pc.oniceconnectionstatechange = evaluateRtcConnection;
  pc.onconnectionstatechange = evaluateRtcConnection;

  let audioTransceiver = null;
  const attachMicStream = async (stream) => {
    if (!stream || peerConnection !== pc) return false;
    const track = stream.getAudioTracks()[0];
    if (!track || track.readyState !== "live") return false;
    localStream = stream;
    if (audioTransceiver) {
      try {
        await audioTransceiver.sender.replaceTrack(track);
        audioTransceiver.direction = "sendrecv";
        emitCallDiag("mic_attached_late", "replaceTrack");
        if (callAudioLive) setCallStatus("Live Audio + Chat");
        return true;
      } catch (err) {
        console.warn("[RTC] replaceTrack failed:", err?.message || err);
        return false;
      }
    }
    pc.addTrack(track, stream);
    emitCallDiag("mic_ready", "direct");
    return true;
  };

  rtcLocalMediaPromise = (async () => {
    try {
      const pre = prewarmedStream && prewarmedStream.getTracks().some((t) => t.readyState === "live")
        ? prewarmedStream
        : await (prewarmedMicPromise || navigator.mediaDevices.getUserMedia({
            audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
            video: false,
          }));
      if (!pre || peerConnection !== pc) {
        if (pre && pre !== prewarmedStream) pre.getTracks().forEach((t) => t.stop());
        emitCallDiag("mic_unavailable", "null_or_closed");
        return false;
      }
      return await attachMicStream(pre);
    } catch (err) {
      emitCallDiag("mic_denied", err?.name || err?.message || "denied");
      showToast("Microphone unavailable — continuing in receive-only mode.");
      return false;
    }
  })();

  // Race up to 1.2s for mic permission so slow mobile prompts never stall SDP/ICE setup
  const micResolvedFast = await Promise.race([
    rtcLocalMediaPromise,
    new Promise((resolve) => setTimeout(() => resolve("pending"), 1200)),
  ]);
  if (peerConnection !== pc || !activeCall) return;

  if (micResolvedFast === "pending" || !localStream) {
    try {
      audioTransceiver = pc.addTransceiver("audio", {
        direction: micResolvedFast === "pending" ? "sendrecv" : "recvonly",
      });
      if (micResolvedFast === "pending") {
        setCallStatus("Allow microphone access...");
      }
    } catch (err) {
      console.warn("[RTC] addTransceiver failed:", err?.message || err);
    }
  }

  // Replay any early signals received while setup/Agora fallback was initializing
  if (preInitSignals.length > 0) {
    const buffered = preInitSignals.splice(0, preInitSignals.length);
    for (const item of buffered) {
      rtcSignalQueue = rtcSignalQueue.then(() => handleRtcSignalMessage(item.from, item.signal));
    }
  }

  if (isInitiator) {
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    emitCallDiag("sdp_offer_sent", `mic=${Boolean(localStream)}`);
    socket.emit("webrtc:signal", {
      to: peerId,
      signal: { sdp: { type: offer.type, sdp: offer.sdp } },
    });
  }
}

socket.on("webrtc:signal", ({ from, signal }) => {
  rtcSignalQueue = rtcSignalQueue.then(async () => {
    if (rtcInitPromise) {
      await rtcInitPromise.catch(() => {});
    }
    if (!peerConnection && activeCall && from === activeCall.peerId) {
      if (preInitSignals.length < 64) {
        preInitSignals.push({ from, signal });
      }
      return;
    }
    await handleRtcSignalMessage(from, signal);
  });
});

async function setupAgoraAudio(agora) {
  if (typeof AgoraRTC !== "undefined") {
    AgoraRTC.onAutoplayFailed = () => {
      showEnableAudioPrompt();
    };
  }
  const client = AgoraRTC.createClient({ mode: "rtc", codec: "vp8" });
  agoraClient = client;

  client.on("token-privilege-will-expire", () => {
    if (activeCall) socket.emit("agora:renew_token", { callId: activeCall.callId });
  });

  client.on("token-privilege-did-expire", () => {
    if (activeCall) socket.emit("agora:renew_token", { callId: activeCall.callId });
  });

  client.on("user-published", async (user, mediaType) => {
    await client.subscribe(user, mediaType);
    if (mediaType === "audio" && user.audioTrack) {
      agoraRemoteTrack = user.audioTrack;
      try {
        user.audioTrack.play();
        hideEnableAudioPrompt();
      } catch {
        showEnableAudioPrompt();
      }
    }
  });

  client.on("user-left", () => {
    agoraRemoteTrack = null;
    if (activeCall) setCallStatus("Peer audio disconnected");
  });

  client.on("connection-state-change", (curState, _prevState, reason) => {
    if (agoraClient !== client || !activeCall) return;
    if (curState === "RECONNECTING") {
      setCallStatus("Reconnecting audio...");
    } else if (curState === "CONNECTED") {
      setCallStatus(
        callAudioLive
          ? (agoraLocalTrack ? "Live HD Audio (IP Protected) + Chat" : "HD Receive-Only Audio + Chat")
          : "Audio connected — syncing peer..."
      );
    } else if (curState === "DISCONNECTED" && reason === "NETWORK_ERROR") {
      setCallStatus("Audio disconnected");
      socket.emit("call:media_failed", { callId: activeCall.callId });
    }
  });

  await client.join(agora.appId, agora.channel, agora.token, agora.uid);

  let hasMic = false;
  try {
    agoraLocalTrack = await AgoraRTC.createMicrophoneAudioTrack();
    await client.publish([agoraLocalTrack]);
    hasMic = true;
  } catch {
    showToast("Microphone unavailable — continuing in receive-only mode.");
  }

  notifyServerMediaReady("agora", hasMic);
  setCallStatus(callAudioLive ? "Live HD Audio (IP Protected) + Chat" : "Audio connected — syncing peer...");
}

socket.on("agora:token_renewed", async ({ callId, token }) => {
  if (!agoraClient || !activeCall || activeCall.callId !== callId || !token) return;
  try {
    await agoraClient.renewToken(token);
  } catch {
    showToast("Audio token refresh warning.");
  }
});

socket.on("call:media_status", ({ callId, callerReady, hostReady, billingActive }) => {
  if (!activeCall || activeCall.callId !== callId || billingActive) return;
  const selfReady = activeCall.role === "caller" ? callerReady : hostReady;
  const peerReady = activeCall.role === "caller" ? hostReady : callerReady;
  if (selfReady && !peerReady) {
    setCallStatus("Audio ready — waiting for peer...");
  } else if (!selfReady && peerReady) {
    setCallStatus("Peer audio ready — connecting mic...");
  }
});

function renderLiveCallTimer() {
  if (!activeCall || callTimerAnchorMs === null) return;
  const elapsedSec = Math.max(0, Math.floor((Date.now() - callTimerAnchorMs) / 1000));
  const timerEl = document.getElementById("callTimer");
  if (timerEl) timerEl.textContent = formatTime(elapsedSec);
}

function stopLiveCallTimer() {
  if (callTimerInterval) {
    clearInterval(callTimerInterval);
    callTimerInterval = null;
  }
  callTimerAnchorMs = null;
}

function startLiveCallTimer(billingStartedAtMs, serverNowMs) {
  stopLiveCallTimer();
  const initialElapsedMs =
    Number.isFinite(Number(billingStartedAtMs)) && Number.isFinite(Number(serverNowMs))
      ? Math.max(0, Number(serverNowMs) - Number(billingStartedAtMs))
      : 0;
  callTimerAnchorMs = Date.now() - initialElapsedMs;
  renderLiveCallTimer();
  callTimerInterval = setInterval(renderLiveCallTimer, 1000);
}

function syncLiveCallTimer(elapsedSec) {
  const sec = Math.max(0, Math.floor(Number(elapsedSec) || 0));
  callTimerAnchorMs = Date.now() - sec * 1000;
  const timerEl = document.getElementById("callTimer");
  if (timerEl) timerEl.textContent = formatTime(sec);
  if (!callTimerInterval && activeCall) {
    callTimerInterval = setInterval(renderLiveCallTimer, 1000);
  }
}

document.addEventListener("visibilitychange", () => {
  if (!document.hidden && activeCall && callTimerAnchorMs !== null) {
    renderLiveCallTimer();
  }
});

socket.on("call:audio_live", ({ callId, billingStartedAtMs, serverNowMs }) => {
  if (!activeCall || activeCall.callId !== callId) return;
  callAudioLive = true;
  startLiveCallTimer(billingStartedAtMs, serverNowMs);
  const hasLocal = Boolean(agoraLocalTrack || localStream);
  if (agoraClient) {
    setCallStatus(hasLocal ? "Live HD Audio (IP Protected) + Chat" : "HD Receive-Only Audio + Chat");
  } else {
    setCallStatus(hasLocal ? "Live Audio + Chat" : "Receive-Only Audio + Chat");
  }
});

socket.on("call:started", async ({ callId, role, peerId, peerName, ratePerMin, agora, iceServers }) => {
  if (bgMusic && !bgMusic.paused) {
    bgMusic.pause();
    musicToggleBtn?.classList.remove("playing");
    if (musicToggleBtn) musicToggleBtn.textContent = "🎵 Flute Music";
  }
  strangerModal?.classList.add("hidden");
  photoPopupModal?.classList.add("hidden");
  ringingBanner.classList.add("hidden");
  incomingModal.classList.add("hidden");
  pendingRingingCallId = null;
  pendingIncomingCallId = null;
  callMediaReported = false;
  callAudioLive = false;
  hideEnableAudioPrompt();

  activeCall = { callId, peerId, role };
  chatMessages.innerHTML = "";
  document.getElementById("callPeerName").textContent = `${peerName} (₹${ratePerMin}/min)`;
  document.getElementById("callTimer").textContent = "00:00";
  document.getElementById("callMoney").textContent = "₹0.00";
  setCallStatus("Connecting audio...");
  appShell?.classList.add("hidden");
  callView.classList.remove("hidden");

  let audioConnected = false;
  if (agora && agora.token && window.AgoraRTC) {
    try {
      await setupAgoraAudio(agora);
      audioConnected = true;
    } catch {
      if (agoraLocalTrack) {
        try { agoraLocalTrack.stop(); agoraLocalTrack.close(); } catch {}
        agoraLocalTrack = null;
      }
      if (agoraClient) {
        agoraClient.leave().catch(() => {});
        agoraClient = null;
      }
      agoraRemoteTrack = null;
      showToast("Switching to peer-to-peer backup audio...");
    }
  }

  if (!audioConnected) {
    try {
      rtcInitPromise = setupWebRTC(peerId, role === "caller", iceServers);
      await rtcInitPromise;
    } catch (err) {
      console.error("[RTC] setupWebRTC error:", err);
      emitCallDiag("webrtc_setup_err", err?.name || err?.message || "failed");
      setCallStatus("Audio connection failed");
      if (activeCall && activeCall.callId === callId) {
        socket.emit("call:media_failed", { callId, reason: "webrtc_setup_error" });
      }
      showToast("Could not establish live audio connection.");
    }
  }
});

socket.on("call:tick", (data) => {
  syncLiveCallTimer(data.elapsedSec);
  if (activeCall?.role === "caller") {
    document.getElementById("callMoney").textContent = `-₹${data.totalCharged.toFixed(2)}`;
    updateCallerBalanceUI(data.balance);
  } else {
    document.getElementById("callMoney").textContent = `+₹${data.hostEarned.toFixed(2)}`;
    hostEarnings.textContent = `₹${data.earnings.toFixed(2)}`;
  }
});

function cleanupCallUI() {
  stopLiveCallTimer();
  clearTimeout(iceRestartTimer);
  clearTimeout(rtcDiagTimer);
  iceRestartTimer = null;
  rtcDiagTimer = null;
  iceRestartAttempted = false;
  pendingIceCandidates = [];
  preInitSignals = [];
  gatheredCandTypes = new Set();
  rtcHasTurnRelay = false;
  remoteDescriptionReady = false;
  rtcLocalMediaPromise = null;
  rtcInitPromise = null;
  callMediaReported = false;
  callAudioLive = false;
  agoraRemoteTrack = null;

  if (agoraLocalTrack) {
    try { agoraLocalTrack.stop(); agoraLocalTrack.close(); } catch {}
    agoraLocalTrack = null;
  }
  if (agoraClient) {
    agoraClient.leave().catch(() => {});
    agoraClient = null;
  }
  if (peerConnection) {
    peerConnection.onicecandidate = null;
    peerConnection.onicecandidateerror = null;
    peerConnection.ontrack = null;
    peerConnection.oniceconnectionstatechange = null;
    peerConnection.onconnectionstatechange = null;
    peerConnection.close();
    peerConnection = null;
  }
  if (localStream) {
    localStream.getTracks().forEach((t) => t.stop());
    localStream = null;
  }
  releaseUnusedPrewarmedMic();
  if (remoteAudio) {
    remoteAudio.pause();
    remoteAudio.srcObject = null;
  }

  activeCall = null;
  pendingIncomingCallId = null;
  pendingRingingCallId = null;
  isMuted = false;
  document.getElementById("muteBtn").textContent = "Mute Mic";
  hideEnableAudioPrompt();
  callView.classList.add("hidden");
  ringingBanner.classList.add("hidden");
  incomingModal.classList.add("hidden");
  if (currentUser) appShell?.classList.remove("hidden");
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
  let summary;
  if (reason === "no_answer" && durationSec === 0) {
    summary = "No answer — no charges applied.";
  } else if (reason === "rejected" && durationSec === 0) {
    summary = "Call declined — no charges applied.";
  } else if ((reason === "media_timeout" || reason === "media_failed") && durationSec === 0) {
    summary = "Audio did not connect — no charges applied.";
  } else {
    summary =
      typeof totalCharged === "number"
        ? `Call ended • ${formatTime(durationSec)} • Charged ₹${totalCharged.toFixed(2)}`
        : `Call ended • ${formatTime(durationSec)} • Earned ₹${(hostEarned || 0).toFixed(2)}`;
  }
  showToast(summary);
});

socket.on("disconnect", () => {
  wasDisconnected = true;
  clearPendingCallRequest();
  strangerInput.disabled = true;
  strangerSendBtn.disabled = true;
  strangerReportBtn?.classList.add("hidden");
  if (strangerStatus && !strangerModal?.classList.contains("hidden")) {
    strangerStatus.textContent = "Disconnected — reconnecting...";
  }
  if (activeCall || pendingRingingCallId || pendingIncomingCallId) {
    cleanupCallUI();
    showToast("Network lost — reconnecting...");
  }
});

socket.on("connect", () => {
  if (!wasDisconnected || !currentUser) return;
  wasDisconnected = false;
  if (currentUser.role === "caller" && verifiedPhone && verifiedToken) {
    socket.emit("user:register", {
      role: "caller",
      phone: verifiedPhone,
      sessionToken: verifiedToken,
      name: currentUser.name,
      gender: currentUser.gender || "Any",
      language: currentUser.language || "Malayalam / English",
    });
    showToast("Connection restored.");
  } else if (currentUser.role === "host") {
    showToast("Network reconnected — please re-enter Host Portal to go Online.");
    appShell?.classList.add("hidden");
    setupView?.classList.remove("hidden");
    joinModal?.classList.remove("hidden");
  }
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
  const meta = document.createElement("div");
  meta.className = "msg-meta";
  meta.textContent = `${senderName} • ${timestamp}`;
  const body = document.createElement("div");
  body.textContent = text;
  div.appendChild(meta);
  div.appendChild(body);
  chatMessages.appendChild(div);
  chatMessages.scrollTop = chatMessages.scrollHeight;
});

// Caller Sign Out & DPDP Account Controls
function callerAuthHeaders(json = false) {
  const h = {};
  if (verifiedPhone) h["x-caller-phone"] = verifiedPhone;
  if (verifiedToken) h["x-session-token"] = verifiedToken;
  if (json) h["Content-Type"] = "application/json";
  return h;
}

function appendHistoryItem(container, primaryText, subText) {
  const row = document.createElement("div");
  row.className = "card-row";
  row.style.padding = "8px 0";
  row.style.borderBottom = "1px solid rgba(255,255,255,0.08)";
  const left = document.createElement("div");
  left.textContent = primaryText;
  const right = document.createElement("span");
  right.className = "muted small";
  right.textContent = subText;
  row.appendChild(left);
  row.appendChild(right);
  container.appendChild(row);
}

async function loadCallerHistory() {
  const box = document.getElementById("walletHistoryList");
  if (!box || !verifiedPhone || !verifiedToken) return null;
  try {
    const res = await fetch("/api/caller/my-data", { headers: callerAuthHeaders(false) });
    if (!res.ok) return null;
    const data = await res.json();
    box.innerHTML = "";
    const calls = data.calls || [];
    const payments = data.payments || [];
    if (!calls.length && !payments.length) {
      const p = document.createElement("p");
      p.className = "muted small";
      p.textContent = "No calls or payments recorded yet.";
      box.appendChild(p);
      return data;
    }
    payments.slice(0, 8).forEach((p) => {
      const amt = Number(p.amountInr ?? p.amount_inr ?? 0).toFixed(2);
      const status = String(p.status || "created");
      const dt = p.createdAt || p.created_at;
      const dtStr = dt ? new Date(dt).toLocaleDateString() : "";
      appendHistoryItem(box, `Top-up ₹${amt} (${status})`, dtStr);
    });
    calls.slice(0, 10).forEach((c) => {
      const name = c.hostName || c.host_name || "Host";
      const dur = Number(c.durationSec ?? c.duration_sec ?? 0);
      const chg = Number(c.totalCharged ?? c.total_charged ?? 0).toFixed(2);
      appendHistoryItem(box, `Call with ${name} (${dur}s)`, `-₹${chg}`);
    });
    return data;
  } catch {
    return null;
  }
}

document.getElementById("signOutBtn")?.addEventListener("click", async () => {
  if (verifiedPhone && verifiedToken) {
    await fetch("/api/auth/logout", {
      method: "POST",
      headers: callerAuthHeaders(true),
    }).catch(() => {});
  }
  verifiedToken = "";
  localStorage.removeItem("kc_token");
  socket.disconnect();
  window.location.href = "/";
});

document.getElementById("refreshHistoryBtn")?.addEventListener("click", async () => {
  const ok = await loadCallerHistory();
  showToast(ok ? "Wallet & call history updated." : "Unable to load history right now.");
});

document.getElementById("updateProfileForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const displayName = (document.getElementById("profileNameInput")?.value || "").trim();
  if (!displayName) {
    showToast("Enter a display name to update.");
    return;
  }
  try {
    const res = await fetch("/api/caller/update-profile", {
      method: "POST",
      headers: callerAuthHeaders(true),
      body: JSON.stringify({ displayName }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      showToast(data.error || "Could not update name.");
      return;
    }
    if (currentUser) {
      currentUser.name = data.displayName || displayName;
      userBadge.textContent = `${currentUser.name} • ${currentUser.role.toUpperCase()}`;
    }
    showToast("Display name updated!");
  } catch {
    showToast("Network error updating profile.");
  }
});

document.getElementById("downloadMyDataBtn")?.addEventListener("click", async () => {
  const data = await loadCallerHistory();
  if (!data) {
    showToast("Please verify your session before downloading data.");
    return;
  }
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "kochiconnect-my-data.json";
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  showToast("Personal data export downloaded.");
});

document.getElementById("deleteMyAccountBtn")?.addEventListener("click", async () => {
  if (!confirm("Delete and anonymize your KochiConnect account? Financial transaction ledgers are retained in anonymized form as required by law.")) {
    return;
  }
  try {
    const res = await fetch("/api/caller/delete-account", {
      method: "POST",
      headers: callerAuthHeaders(true),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      showToast(data.error || "Unable to delete account.");
      return;
    }
    localStorage.removeItem("kc_token");
    localStorage.removeItem("kc_phone");
    showToast("Your account has been deleted & anonymized.");
    setTimeout(() => { window.location.href = "/"; }, 1200);
  } catch {
    showToast("Network error deleting account.");
  }
});

// Host Calls & Payouts History
document.getElementById("refreshHostHistoryBtn")?.addEventListener("click", () => {
  socket.emit("host:get_history");
});

socket.on("host:history", ({ calls = [], payouts = [] } = {}) => {
  const box = document.getElementById("hostHistoryList");
  if (!box) return;
  box.innerHTML = "";
  if (!calls.length && !payouts.length) {
    const p = document.createElement("p");
    p.className = "muted small";
    p.textContent = "No completed calls or settlements yet.";
    box.appendChild(p);
    return;
  }
  payouts.slice(0, 5).forEach((p) => {
    const amt = Number(p.amount || 0).toFixed(2);
    const dt = p.createdAt ? new Date(p.createdAt).toLocaleDateString() : "";
    appendHistoryItem(box, `Payout Settled ₹${amt}`, dt || String(p.reference || ""));
  });
  calls.slice(0, 10).forEach((c) => {
    const callerName = c.callerName || c.caller_name || "Caller";
    const dur = Number(c.durationSeconds ?? c.duration_sec ?? 0);
    const earned = Number(c.hostEarned ?? c.host_earned ?? 0).toFixed(2);
    appendHistoryItem(box, `Call (${callerName}, ${dur}s)`, `+₹${earned}`);
  });
});
