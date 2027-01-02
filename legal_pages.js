function renderLegalShell(title, bodyHtml) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${title} — KochiConnect</title>
  <link rel="icon" href="/icon.svg" type="image/svg+xml" />
  <style>
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0b0816;
      color: #f8fafc;
      line-height: 1.65;
      padding: 28px 16px 64px;
    }
    .wrap {
      max-width: 780px;
      margin: 0 auto;
      background: rgba(255, 255, 255, 0.045);
      border: 1px solid rgba(255, 255, 255, 0.12);
      border-radius: 20px;
      padding: 28px 24px;
    }
    .top {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 12px;
      margin-bottom: 18px;
      border-bottom: 1px solid rgba(255, 255, 255, 0.1);
      padding-bottom: 14px;
    }
    .brand { font-weight: 800; font-size: 1.15rem; color: #fff; text-decoration: none; }
    .brand span { color: #f29a8f; }
    nav a {
      color: #cbd5e1;
      text-decoration: none;
      margin-left: 12px;
      font-size: 0.88rem;
    }
    nav a:hover { color: #f29a8f; }
    h1 { margin: 0 0 8px; font-size: 1.6rem; color: #fff; }
    h2 { margin: 22px 0 6px; font-size: 1.08rem; color: #ffd7d1; }
    p, li { color: #cbd5e1; font-size: 0.94rem; }
    .meta { color: #94a3b8; font-size: 0.82rem; margin-bottom: 18px; }
    .back {
      display: inline-block;
      margin-top: 18px;
      padding: 9px 16px;
      border-radius: 999px;
      background: linear-gradient(135deg, #f4b29c 0%, #e7788e 55%, #cf527f 100%);
      color: #160a14;
      font-weight: 700;
      text-decoration: none;
      font-size: 0.88rem;
    }
    .back:hover { filter: brightness(1.05); }
    .contact-form {
      margin-top: 18px;
      padding: 18px;
      border-radius: 16px;
      background: rgba(255, 255, 255, 0.035);
      border: 1px solid rgba(255, 255, 255, 0.12);
      display: flex;
      flex-direction: column;
      gap: 12px;
    }
    .contact-form label {
      display: block;
      font-size: 0.85rem;
      font-weight: 600;
      color: #f1f5f9;
      margin-bottom: 4px;
    }
    .contact-form input, .contact-form select, .contact-form textarea {
      width: 100%;
      box-sizing: border-box;
      padding: 10px 12px;
      border-radius: 10px;
      border: 1px solid rgba(255, 255, 255, 0.16);
      background: rgba(11, 8, 22, 0.85);
      color: #f8fafc;
      font-family: inherit;
      font-size: 0.92rem;
    }
    .contact-form textarea { min-height: 96px; resize: vertical; }
    .contact-form button {
      align-self: flex-start;
      border: none;
      cursor: pointer;
      padding: 10px 20px;
      border-radius: 999px;
      background: linear-gradient(135deg, #f4b29c 0%, #e7788e 55%, #cf527f 100%);
      color: #160a14;
      font-weight: 700;
      font-size: 0.9rem;
    }
    .contact-form button:disabled { opacity: 0.55; cursor: not-allowed; }
    .hp-field { position: absolute; left: -9999px; width: 1px; height: 1px; overflow: hidden; }
    .warn-note { color: #fcd34d; font-size: 0.84rem; margin: 0; }
    .status-msg { font-size: 0.9rem; margin: 4px 0 0; min-height: 20px; }
    .status-ok { color: #6ee7b7; }
    .status-err { color: #fca5a5; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="top">
      <a class="brand" href="/">Kochi<span>Connect</span> &hearts;</a>
      <nav>
        <a href="/terms">Terms</a>
        <a href="/privacy">Privacy (DPDP)</a>
        <a href="/refund">Refunds</a>
        <a href="/contact">Contact &amp; Grievance</a>
      </nav>
    </div>
    <h1>${title}</h1>
    <div class="meta">Platform: Kochi Connect (18+ Safe Audio &amp; Chat) &bull; Operated by Assist’R &bull; Kochi, Kerala, India</div>
    ${bodyHtml}
    <a class="back" href="/">&larr; Return to KochiConnect</a>
  </div>
</body>
</html>`;
}

const LEGAL_PAGES = {
  terms: renderLegalShell(
    "Terms of Service (18+)",
    `<h2>1. Eligibility &amp; 18+ Restriction</h2>
     <p>You must be at least <strong>18 years of age</strong> to access or use KochiConnect. Minors are strictly prohibited. Accounts suspected of underage use or policy violations are restricted immediately.</p>
     <h2>2. Strictly SFW Community &amp; Prohibited Services</h2>
     <p>Kochi Connect (operated by Assist’R) is a friendly 1-on-1 social audio and text conversation platform. <strong>Escort services, sexual services, and explicit or adult content are strictly prohibited.</strong> Harassment, abusive speech, hate speech, nudity, sexual requests or solicitation, sharing unsolicited phone numbers, spam links, or fraud result in immediate blocking and permanent account bans.</p>
     <h2>3. Pay-Per-Minute Pricing &amp; Wallet Credits</h2>
     <p>Wallet top-ups are offered in prepaid INR packs (₹99, ₹299, ₹499). Wallet credits are <strong>closed-loop service credits</strong> that are <strong>non-transferable</strong>, <strong>non-withdrawable</strong> (not redeemable for cash), and <strong>usable only for eligible Kochi Connect services</strong>. Paid voice calls are billed cumulatively from your prepaid wallet (standard rate ₹10/minute; minimum 10-second active audio billing increments). Failed audio connections are charged ₹0.00.</p>
     <h2>4. Host Revenue Share</h2>
     <p>Approved hosts earn <strong>40%</strong> of billable call charges (₹4.00/minute on a ₹10/minute call); KochiConnect retains <strong>60%</strong> (₹6.00/minute) for platform, audio infrastructure, payment gateway, and operational costs.</p>`
  ),
  privacy: renderLegalShell(
    "Privacy Policy & DPDP Act 2023 Notice",
    `<h2>1. Data Fiduciary &amp; Explicit Consent</h2>
     <p><strong>Assist’R</strong>, operating Kochi Connect, acts as the Data Fiduciary for personal data collected on this platform under India's <strong>Digital Personal Data Protection Act, 2023 (DPDP Act)</strong>. By registering via OTP and confirming consent, you consent to processing only the data necessary to operate Kochi Connect safely.</p>
     <h2>2. Personal Data We Collect &amp; Minimisation</h2>
     <ul>
       <li><strong>Callers:</strong> 10-digit Indian mobile number (for OTP wallet protection), chosen display name, optional gender preference/language, wallet balances, Razorpay order/payment IDs, and call billing durations.</li>
       <li><strong>Hosts:</strong> Stage name, invite code, securely hashed PIN, UPI ID for 40% payouts, and call/payout ledgers.</li>
       <li><strong>Stranger Chat:</strong> Anonymous cryptographically signed session token and moderation IP HMAC hash (used solely for ban/report abuse prevention). Chat message contents are relayed live and not permanently archived.</li>
     </ul>
     <h2>3. Data Processors &amp; Third-Party Services</h2>
     <p>To deliver KochiConnect, strictly scoped data is processed via: <strong>Supabase PostgreSQL</strong> (encrypted database storage), <strong>Razorpay</strong> (UPI/card payment checkout), <strong>Fast2SMS</strong> (SMS OTP delivery), <strong>Agora</strong> (encrypted live audio relay), and <strong>Render</strong> (application hosting).</p>
     <h2>4. Security Safeguards</h2>
     <p>All traffic runs over HTTPS/TLS. OTPs and session tokens are stored as cryptographic SHA-256 hashes (never plaintext), and database tables enforce Row-Level Security and strict access controls to protect account records.</p>
     <h2>5. Your DPDP Rights (Access, Correction, Withdrawal &amp; Erasure)</h2>
     <ul>
       <li><strong>Right to Access &amp; Correction:</strong> Callers and hosts may request access to or correction of their stored profile, wallet ledger, payment records, and call history by contacting our Grievance Desk (see our <a href="/contact" style="color:#f29a8f;">Contact &amp; Grievance</a> page).</li>
       <li><strong>Withdrawal of Consent &amp; Erasure:</strong> Callers and hosts may withdraw consent or request account anonymization or erasure by contacting our Grievance Desk. Immutable tax and accounting transaction ledgers are retained only as legally required under Indian financial and GST laws with personal identifiers removed.</li>
     </ul>
     <h2>6. Children's Data</h2>
     <p>KochiConnect is strictly for adults (18+) and does not knowingly process personal data of anyone under 18.</p>
     <h2>7. Grievance Redressal</h2>
     <p>For any DPDP access, correction, consent withdrawal, or data grievance requests, contact our Grievance Desk at <strong>grievance@kochiconnect.in</strong> (see our <a href="/contact" style="color:#f29a8f;">Contact &amp; Grievance</a> page).</p>`
  ),
  refund: renderLegalShell(
    "Refund & Cancellation Policy",
    `<h2>1. Prepaid Wallet Credits</h2>
     <p>Wallet packs (₹99, ₹299, ₹499) on Kochi Connect (operated by Assist’R) are prepaid <strong>closed-loop service credits</strong>. They are <strong>non-transferable</strong>, <strong>non-withdrawable</strong> (not redeemable for cash), and <strong>usable only for eligible Kochi Connect services</strong>.</p>
     <h2>2. Failed or Double-Debited Payments</h2>
     <p>If an amount is debited from your bank/UPI account during a failed, cancelled, or timed-out Razorpay payment without coins being credited to your KochiConnect wallet, it is automatically reversed by Razorpay/your bank within <strong>5–7 business days</strong>.</p>
     <h2>3. Dropped Calls &amp; Failed Audio</h2>
     <p>Billing begins only after audio media readiness is confirmed on both sides, and stops immediately when a call drops or ends. Calls where audio fails to connect incur <strong>₹0.00</strong>.</p>
     <h2>4. Dispute Support</h2>
     <p>For duplicate-charge or failed-payment assistance, contact us with your Razorpay Order/Payment ID via the <a href="/contact" style="color:#f29a8f;">Contact &amp; Grievance</a> page.</p>`
  ),
  contact: renderLegalShell(
    "Contact & Grievance Redressal",
    `<h2>Customer Support &amp; DPDP Grievance Officer</h2>
     <p>If you have questions about payments, refunds, safety reports, 18+ compliance, or DPDP personal data access/correction/erasure requests, please reach out:</p>
     <ul>
       <li><strong>Platform Name:</strong> Kochi Connect</li>
       <li><strong>Operated By:</strong> Assist’R</li>
       <li><strong>Location:</strong> Kochi, Ernakulam District, Kerala, India</li>
       <li><strong>Grievance &amp; Safety Support:</strong> Use the in-app <em>Report / Block</em> button for urgent abuse takedowns, or email <strong>grievance@kochiconnect.in</strong> (include your masked phone last 4 digits or Razorpay Order ID).</li>
       <li><strong>Response Timeline:</strong> Safety takedowns and DPDP data grievances are reviewed within 24–72 hours.</li>
     </ul>
     <h2>Submit a Support or Grievance Enquiry</h2>
     <p>Use the secure form below to reach Kochi Connect Support (operated by Assist’R) regarding payments, refunds, safety, technical issues, or general enquiries.</p>
     <form id="publicContactForm" class="contact-form" novalidate>
       <p class="warn-note">Never share passwords, OTPs, Aadhaar, PAN, or bank PINs here. For urgent in-call abuse, use the in-call Report / Block button immediately.</p>
       <div class="hp-field" aria-hidden="true">
         <label for="contactWebsite">Website</label>
         <input id="contactWebsite" name="website" type="text" tabindex="-1" autocomplete="off" />
       </div>
       <div>
         <label for="contactCategory">Category *</label>
         <select id="contactCategory" name="category" required>
           <option value="payments">Payments</option>
           <option value="refunds">Refunds</option>
           <option value="safety">Safety</option>
           <option value="technical">Technical Issues</option>
           <option value="general">General Enquiries</option>
         </select>
       </div>
       <div>
         <label for="contactName">Your Name / Display Name *</label>
         <input id="contactName" name="senderName" type="text" maxlength="60" required placeholder="e.g. Arun" />
       </div>
       <div>
         <label for="contactReply">Your Email or 10-Digit Mobile (for our reply) *</label>
         <input id="contactReply" name="replyContact" type="text" maxlength="120" required placeholder="you@example.com or 98XXXXXXXX" />
       </div>
       <div>
         <label for="contactRef">Payment Order ID or Call ID (optional)</label>
         <input id="contactRef" name="orderOrCallRef" type="text" maxlength="80" placeholder="Optional reference ID" />
       </div>
       <div>
         <label for="contactMessage">Message *</label>
         <textarea id="contactMessage" name="message" maxlength="1000" required placeholder="Describe your enquiry (10–1000 characters)..."></textarea>
       </div>
       <button type="submit" id="contactSubmitBtn">Submit Enquiry</button>
       <p id="contactStatusMsg" class="status-msg" role="status" aria-live="polite"></p>
     </form>
     <script src="/contact.js" defer></script>`
  ),
};

module.exports = { LEGAL_PAGES };
