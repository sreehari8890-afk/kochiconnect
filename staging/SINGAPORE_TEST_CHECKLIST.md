# KochiConnect — Singapore Isolated Test Checklist

**Isolation Rule:** The existing Oregon website (`https://kochiconnect.onrender.com`) and production Supabase (`vojxgbcqfyxygmrvizjj`) remain completely separate and untouched throughout this entire checklist.

---

## 1. Pre-Test Isolation & Health Verification
- [ ] Confirm `STAGING_ISOLATION_MODE=true` is set on the Singapore test service.
- [ ] Confirm `DATABASE_URL` points exclusively to Neon Singapore (`*.ap-southeast-1.aws.neon.tech`) and `SUPABASE_URL`, `SUPABASE_SERVICE_KEY`, `FAST2SMS_API_KEY`, and `rzp_live_*` are absent.
- [ ] Verify `GET /api/health` returns HTTP `200` with `{"ok":true,"mode":"postgres","dbOk":true}` over strict TLS (`rejectUnauthorized: true`).
- [ ] Measure response latency from Kerala/India (target: ~50–120 ms warm).

## 2. Login & Authentication
- [ ] Caller OTP flow rejects verification (`400`) when DPDP consent checkbox is unticked.
- [ ] Caller sign-in succeeds with affirmative consent; session persists across refresh and revokes cleanly on **Sign Out**.
- [ ] Host login works for synthetic host (`SG-TEST-ANANYA`) with 6+ char PIN; wrong PIN rejected; 5 failed attempts trigger 15-minute lockout.
- [ ] Admin Dashboard unlocks via Bearer session (`POST /api/admin/login`) with **0** browser console or CSP errors, and locks out on **Sign Out**.

## 3. Audio Calls (Cross-Network)
- [ ] Connect synthetic Caller on 4G/5G mobile data and synthetic Host on separate Wi-Fi.
- [ ] Confirm bidirectional audio connects cleanly via Agora (when staging Agora keys are set) and microphone permission prompt behaves cleanly.
- [ ] Confirm failed/rejected audio call incurs `₹0.00` charge.

## 4. Wallet & Billing (`₹10/min`, 40% Host / 60% Platform)
- [ ] Confirm ₹0-balance caller is blocked from initiating paid calls.
- [ ] Run a 20s–60s synthetic call and verify exact billing (`₹10/min`: Host earns 40% = `₹4/min`, Platform earns 60% = `₹6/min`).
- [ ] Confirm Admin Dashboard shows `Wallet Ledger Mismatches = 0`.

## 5. Payments (Razorpay Test Mode Only)
- [ ] Confirm `wallet:topup` free demo bypass is rejected when `NODE_ENV=production` or Razorpay Test Mode is active.
- [ ] Complete 1 Razorpay **Test Mode** (`rzp_test_...`) payment and verify wallet credits exactly once across checkout verify + duplicate webhook delivery.
- [ ] Confirm forged webhook HMAC signature returns `401` and logs a `CRITICAL` security incident.

## 6. Security Controls
- [ ] Confirm `Content-Security-Policy` `script-src` contains no `'unsafe-inline'` and `/admin.js` loads HTTP `200`.
- [ ] Confirm cross-origin HTTP POST (`Origin` / `Sec-Fetch-Site: cross-site`) returns `403` and cross-origin Socket.IO handshake is blocked.
- [ ] Test **Reset PIN** button in Admin Dashboard: old PIN fails, new PIN works, `admin_audit_logs` records 1 `host_pin_reset` entry with zero plaintext PIN.

## 7. Privacy (DPDP Act 2023)
- [ ] Confirm standalone `/terms`, `/privacy`, `/refund`, and `/contact` return HTTP `200`.
- [ ] Verify **Download My Data** includes `consentVersion` & `consentAcceptedAt`, **Update Name** persists, and **Delete Account** anonymizes PII (`del_...`, `Deleted User`) while blocking deletion during an active call (`409`).
