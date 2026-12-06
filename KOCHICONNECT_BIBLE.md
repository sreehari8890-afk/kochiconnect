# KochiConnect ♥ — Complete Master Bible

**Tagline:** *Where Hearts Meet • ഹൃദയങ്ങൾ ഒന്നാകുന്നിടം*  
**Public Website:** https://kochiconnect.onrender.com  
**Private Host Portal (for your friends):** https://kochiconnect.onrender.com/?host=1  
**Admin Dashboard:** https://kochiconnect.onrender.com/admin.html  
**Admin Secret PIN:** `kochi9090` *(stored in Render Environment Variables as `ADMIN_PIN`)*

---

## 1. Live Accounts & Cloud Infrastructure (All ₹0 Free Tier)
| Service | Details & Links |
| :--- | :--- |
| **Live Web Hosting (Render)** | `https://kochiconnect.onrender.com` (Dashboard: `https://dashboard.render.com/web/srv-dc8jla6i0phs73ctgmbg`) |
| **Source Code (GitHub)** | `https://github.com/sreehari8890-afk/kochiconnect` (`sreehari8890-afk`, auto-deploys to Render on every commit to `main`) |
| **Permanent Database (Supabase)** | Project `kochiconnect` (`vojxgbcqfyxygmrvizjj`), Region: **Mumbai (`ap-south-1`)**, Table: `kochiconnect_state` |
| **HD Audio (Agora)** | Project `kochiconnect` (`FQeDm8GXb`), **10,000 free mins/month**, IP-protected RTC tokens |
| **Google Search Console** | Verified via HTML tag + `/sitemap.xml` submitted (`Success`) |
| **Local Project Folder** | `C:\Users\SREEHARI\.gemini\antigravity\scratch\voice-connect-mvp` |

### Render Environment Variables Configured
- `ADMIN_PIN` = `kochi9090`
- `SUPABASE_URL` = `https://vojxgbcqfyxygmrvizjj.supabase.co`
- `SUPABASE_SERVICE_KEY` = *(configured in Render)*
- `AGORA_APP_ID` = `2eb9858365874f51a2cfef736ef7440e`
- `AGORA_APP_CERTIFICATE` = *(configured in Render)*
- *(Optional future keys)*: `FAST2SMS_API_KEY` (real SMS OTPs), `RAZORPAY_KEY_ID` & `RAZORPAY_KEY_SECRET` (real UPI payments)

---

## 2. How Every User Type Enters & Uses KochiConnect ♥
1. **Normal Callers (`https://kochiconnect.onrender.com`):**
   - See a clean user-only signup (no confusing Caller/Host tabs).
   - Verify their **10-digit mobile number with OTP** (Demo OTP works immediately; add `FAST2SMS_API_KEY` in Render for live SMS), enter Display Name & Gender, confirm 18+, and start with **₹100 demo balance** tied permanently to their phone number.
   - Can call a **Random Available Host**, pick an online host, or use **Free Anonymous Stranger Text Chat**.
2. **Your Friend Hosts (`https://kochiconnect.onrender.com/?host=1`):**
   - Share this private link only with friends you approve.
   - Opens the **Host Portal ♥** automatically; she enters her **Host Invite Code** (e.g. `KOCHI-ANANYA`, `KOCHI-MEERA`, or codes you create in `/admin.html`).
   - Strangers **only see her stage name**—never her real name, phone, or UPI ID.
   - Inside her dashboard she saves her **Private Payout UPI ID** (only visible to you in `/admin.html`) and earns **40%** of every minute billed.
3. **You — Admin (`https://kochiconnect.onrender.com/admin.html`, PIN `kochi9090`):**
   - View **Total Caller Revenue**, **Your 60% Platform Profit**, and **Hosts' 40% Share**.
   - Create new **Host Invite Codes**, view hosts' private UPI IDs, click **Mark Paid** after sending UPI payouts, and review **Safety Reports**.

---

## 3. All Features Built & Verified
- **Visuals, Splash & Sound:**
  - Dark-twilight velvet **`KC ♥`** logo splash intro animation on page open (~1.35s)
  - Cohesive dark-twilight glassmorphic design (`#0b0816` + rose-gold & amber accents) across landing page, caller/host app shell, active call drawer, and `/admin.html`
  - Hero twilight balcony preview (`buddy-balcony.jpg`) with floating live badge & animated audio waveform
  - Editorial `Playfair Display` + `Plus Jakarta Sans` + Malayalam (`Gayathri`) typography, **"Popular Hosts Online"**, and **"Find Your Buddy"** bento gallery
  - Rotating Malayalam right-side hook pill (*"സംസാരിക്കാൻ ആരുമില്ലേ?" → "നമുക്ക് സംസാരിക്കാം." → "അപരിചിതരിൽ നിന്ന് സുഹൃത്തുക്കളിലേക്ക്... ♥" → "വരൂ, കണക്ട് ചെയ്യാം!"*)
  - Romantic **Kochi Twilight Flute** (`flute-music.mp3`, 3:58) continuous loop that auto-plays on open/first touch and **automatically pauses** during live voice calls
- **Payments (Razorpay UPI Ready):**
  - Built-in Razorpay Orders + HMAC-SHA256 verification (`/api/payments/config`, `/api/payments/create-order`, `/api/payments/verify`) for ₹99 / ₹299 / ₹499 coin packs — automatically falls back to Demo Top-up when `RAZORPAY_KEY_ID` / `RAZORPAY_KEY_SECRET` are unset, and activates live UPI Checkout the moment keys are added in Render
- **Free Stranger Chat + AI Buddy:**
  - 100% anonymous **Stranger-to-Stranger** text chat (no names or genders shared)
  - Transparent **`🤖 Kochi AI Buddy (Bot)`** fallback for quiet hours (chats warmly in Manglish/English for free)
- **Safety, PWA & SEO:**
  - In-call **Report / Block** button (ends call immediately, logs report to Admin, blocks future matching)
  - 18+ confirmation + **Terms of Service**, **Privacy Policy**, **Refund Policy**, and **18+ Safety & Grievance** modals
  - Installable **PWA** (`manifest.json`, `sw.js`, `icon.svg`) + **SEO** (`robots.txt`, `sitemap.xml`, OpenGraph tags)

---

## 4. Next Steps to Launch & Earn Real Money
1. **Push Updated Code to GitHub `main`:** Upload/commit the latest files to `sreehari8890-afk/kochiconnect` (`main`) so Render auto-deploys.
2. **Live Call Test with a Friend:** Open `?host=1` (`KOCHI-ANANYA`) on one phone and `https://kochiconnect.onrender.com` on another phone to test live Agora HD audio + chat + 10-second billing ticks.
3. **Real SMS & Real UPI Payments:** Add **Fast2SMS** (`FAST2SMS_API_KEY`) and **Razorpay** (`RAZORPAY_KEY_ID` / `RAZORPAY_KEY_SECRET`) in Render Environment Variables — both are already wired in code.
4. **Custom Domain (~₹700/year):** Buy `kochiconnect.in` and connect it to Render.
5. **Scheduled Kochi Host Hours:** Run fixed evening hours (e.g., **7 PM – 11 PM daily**) with 3–5 friends online and promote locally via Instagram Reels & WhatsApp.
