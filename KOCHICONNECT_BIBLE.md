# KochiConnect ♥ — Project Bible

**Tagline:** *Where Hearts Meet.*  
**Focus:** 18+ Safe SFW 1-on-1 Paid Audio & Live Chat Platform (Kochi, Kerala)

---

## 1. How the Business Model Works
- **Callers (Strangers):** Sign in with a display name, get ₹100 free demo credits (or top up ₹99 / ₹299 / ₹499 packs), and call either a **Random Available Host** or pick a specific online host.
- **Hosts (Your Friends):** Enter using a private **Host Invite Code** created by you. Strangers only see her **stage name**—her real identity and UPI ID stay private.
- **Revenue Split:** Callers pay per minute (e.g., `₹10/min`, billed every 10 seconds).
  - **40%** goes to the Host's earnings.
  - **60%** is your Platform margin.

---

## 2. Quick Access & Passwords (Local Testing)
- **Website URL:** `http://localhost:3000`
- **Admin Dashboard URL:** `http://localhost:3000/admin.html`
- **Default Admin PIN:** `1234` *(Set `ADMIN_PIN` environment variable when publishing online!)*
- **Pre-loaded Demo Host Invite Codes:**
  - `KOCHI-ANANYA` (Ananya, Female, ₹10/min)
  - `KOCHI-MEERA` (Meera, Female, ₹10/min)

---

## 3. How to Start & Stop on Your Laptop
1. Open PowerShell or Terminal in:  
   `C:\Users\SREEHARI\.gemini\antigravity\scratch\voice-connect-mvp`
2. Run:
   ```bash
   npm start
   ```
3. Open `http://localhost:3000` in your browser (open 2 tabs—one Caller, one Host—to test live calls).
4. Press `Ctrl + C` in the terminal to stop the server.

---

## 4. Project File Map
| File | What It Does |
| :--- | :--- |
| `server.js` | Main Node.js + Express + Socket.io server (matching, WebRTC signaling, 10s billing ticks, Report/Block, Admin API) |
| `db.js` | Persistent JSON database helper (saves to `db.json`) |
| `db.json` | Auto-created database file storing hosts, caller balances, call logs, and safety reports |
| `public/index.html` | Main landing page + Join modal + Caller/Host dashboards + Call & Chat screens + 18+ Legal modals |
| `public/styles.css` | Kerala twilight hero styling, OkCupid-style pop cards, floral edges, floating right-side hook, and dark-neon app UI |
| `public/app.js` | Frontend logic (WebRTC audio, Socket.io chat, rotating hook, photo pop-ups, host UPI save, report/block) |
| `public/admin.html` | Admin Dashboard (total revenue, 60%/40% split, create Host Invite Codes, view private UPIs, mark payouts paid, view reports) |
| `public/manifest.json` & `public/sw.js` | PWA config so users can install KochiConnect on their phone home screen |
| `public/icon.svg` | Main `KC ♥` heart logo |
| `public/images/` | Custom visuals (`kochi-banner.png`, `hero-audio.jpg`, `host-1.jpg`, `host-girl-2.jpg`, `host-2.jpg`) |

---

## 5. Safety & Razorpay Readiness
- **In-Call Report / Block:** Instantly ends the call, logs the report to `/admin.html`, and blocks that caller/host pair from matching again.
- **18+ Gate & Policies:** Footer includes Terms of Service, Privacy Policy, Refund Policy, and 18+ Safety & Grievance modals.

---

## 6. Roadmap to Launch Online (₹0 Upfront)
1. **Publish Online for ₹0:** Push this folder to GitHub and deploy on **Render** (free tier) with `ADMIN_PIN` set in environment variables.
2. **Switch Audio to Agora / 100ms:** 10,000 free minutes/month + hides user IP addresses + reliable on Indian 4G/5G.
3. **Real Database & Phone OTP:** Upgrade `db.js` to **Supabase (PostgreSQL)** + Phone OTP login.
4. **Live UPI Payments:** Connect **Razorpay** checkout to `wallet:topup` with webhook verification.
