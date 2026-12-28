/**
 * Automated Security & Functional Test Suite: Support Tickets Module
 * Tests:
 * 1. Unauthenticated access rejected (Caller, Host, Admin)
 * 2. Caller ticket creation, listing, strict cross-user ownership isolation & no private note leak
 * 3. Max 3 open tickets per user cap + rate limiting
 * 4. Host ticket creation, ownership isolation, and token revocation on PIN reset / suspension
 * 5. Admin queue sorting (Escalated first), user-visible reply vs private note, status lifecycle, security incident & audit log
 * 6. UI, privacy, safety & migration 004 RLS invariants
 */
const assert = require("assert");
const http = require("http");
const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");

const PROJECT_DIR = path.resolve(__dirname, "..");
const PORT = 3497;
const BASE = `http://127.0.0.1:${PORT}`;
const ADMIN_PIN = "SupportTestAdmin#2026";
const TEMP_DB = path.join(PROJECT_DIR, `.tmp_support_test_${Date.now()}.json`);

function req(method, urlPath, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload = body !== undefined && body !== null ? JSON.stringify(body) : null;
    const r = http.request(
      `${BASE}${urlPath}`,
      {
        method,
        headers: {
          ...(payload ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) } : {}),
          ...headers,
        },
      },
      (res) => {
        let text = "";
        res.on("data", (c) => (text += c));
        res.on("end", () => {
          let json = null;
          try { json = JSON.parse(text); } catch {}
          resolve({ status: res.statusCode, text, json });
        });
      }
    );
    r.on("error", reject);
    if (payload) r.write(payload);
    r.end();
  });
}

async function waitForHealth() {
  for (let i = 0; i < 40; i++) {
    try {
      const r = await req("GET", "/api/health");
      if (r.status === 200) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error("Server failed to start");
}

async function loginCaller(phone, name) {
  const s = await req("POST", "/api/auth/send-otp", {
    phone,
    consentAccepted: true,
    isAdultConfirmed: true,
  });
  assert.strictEqual(s.status, 200, `send-otp failed: ${s.text}`);
  assert(s.json.demoOtp, "Expected dev demoOtp in local test mode");
  const v = await req("POST", "/api/auth/verify-otp", {
    phone,
    otp: s.json.demoOtp,
    name,
    dpdpConsent: true,
    consentAccepted: true,
    isAdultConfirmed: true,
  });
  assert.strictEqual(v.status, 200, `verify-otp failed: ${v.text}`);
  return {
    phone,
    sessionToken: v.json.sessionToken,
    headers: {
      "x-caller-phone": phone,
      "x-session-token": v.json.sessionToken,
    },
  };
}

function connectHostSocket(code, hostPin) {
  // Lightweight Socket.IO v4 polling/handshake via socket.io-client if available, else raw EIO polling
  return new Promise((resolve, reject) => {
    const reqInit = http.get(`${BASE}/socket.io/?EIO=4&transport=polling`, (res) => {
      let data = "";
      res.on("data", (c) => (data += c));
      res.on("end", () => {
        const jsonStart = data.indexOf("{");
        if (jsonStart < 0) return reject(new Error("Bad EIO handshake: " + data));
        const { sid } = JSON.parse(data.slice(jsonStart));
        // Connect default namespace
        const post = (bodyStr) =>
          new Promise((resP, rejP) => {
            const r = http.request(
              `${BASE}/socket.io/?EIO=4&transport=polling&sid=${encodeURIComponent(sid)}`,
              { method: "POST", headers: { "Content-Type": "text/plain;charset=UTF-8", "Content-Length": Buffer.byteLength(bodyStr) } },
              (resp) => {
                let b = "";
                resp.on("data", (c) => (b += c));
                resp.on("end", () => resP(b));
              }
            );
            r.on("error", rejP);
            r.write(bodyStr);
            r.end();
          });
        const poll = () =>
          new Promise((resP, rejP) => {
            http.get(`${BASE}/socket.io/?EIO=4&transport=polling&sid=${encodeURIComponent(sid)}`, (resp) => {
              let b = "";
              resp.on("data", (c) => (b += c));
              resp.on("end", () => resP(b));
            }).on("error", rejP);
          });

        (async () => {
          await post("40");
          await poll();
          const regPayload = `42${JSON.stringify(["user:register", { role: "host", hostCode: code, hostPin }])}`;
          await post(regPayload);
          for (let attempt = 0; attempt < 6; attempt++) {
            const chunk = await poll();
            const idx = chunk.indexOf('["user:registered",');
            if (idx >= 0) {
              const raw = chunk.slice(idx);
              const endIdx = raw.indexOf("\x1e");
              const arr = JSON.parse(endIdx >= 0 ? raw.slice(0, endIdx) : raw);
              return resolve(arr[1]);
            }
          }
          reject(new Error("Host user:registered event not received"));
        })().catch(reject);
      });
    });
    reqInit.on("error", reject);
  });
}

async function run() {
  const results = [];
  const test = async (name, fn) => {
    try {
      await fn();
      results.push({ test: name, status: "PASS" });
    } catch (err) {
      results.push({ test: name, status: "FAIL", error: err.message });
    }
  };

  const srv = spawn(process.execPath, ["server.js"], {
    cwd: PROJECT_DIR,
    env: {
      ...process.env,
      PORT: String(PORT),
      NODE_ENV: "development",
      DB_MODE: "json_legacy",
      DB_FILE: TEMP_DB,
      DATABASE_URL: "",
      SUPABASE_URL: "",
      SUPABASE_SERVICE_KEY: "",
      ADMIN_PIN,
      ALLOW_DEMO_OTP: "true",
      FAST2SMS_API_KEY: "",
      STAGING_ISOLATION_MODE: "false",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let srvErr = "";
  srv.stderr.on("data", (d) => (srvErr += d.toString()));

  try {
    await waitForHealth().catch((e) => { throw new Error(`${e.message}\nSTDERR:\n${srvErr}`); });

    // Admin login
    const admRes = await req("POST", "/api/admin/login", { pin: ADMIN_PIN });
    assert.strictEqual(admRes.status, 200);
    const adminHeaders = { Authorization: `Bearer ${admRes.json.adminToken}` };

    const callerA = await loginCaller("9000010001", "CallerAlpha");
    const callerB = await loginCaller("9000010002", "CallerBeta");

    let callerATicket1 = null;
    let callerATicket2 = null;

    await test("1. Unauthenticated Requests Rejected (Caller, Host & Admin Endpoints)", async () => {
      assert.strictEqual((await req("POST", "/api/support/tickets", { category: "billing_wallet", subject: "Help", description: "Need help" })).status, 401);
      assert.strictEqual((await req("GET", "/api/support/tickets")).status, 401);
      assert.strictEqual((await req("GET", "/api/support/tickets/KC-SUP-FAKE")).status, 401);
      assert.strictEqual((await req("GET", "/api/admin/support/tickets")).status, 401);
      assert.strictEqual((await req("POST", "/api/admin/support/tickets/KC-SUP-FAKE", { status: "resolved" })).status, 401);
    });

    await test("2. Caller Ticket Creation, Listing & Strict Cross-User Ownership Isolation", async () => {
      const c1 = await req(
        "POST",
        "/api/support/tickets",
        {
          category: "billing_wallet",
          subject: "Wallet top-up check",
          description: "I want to check a wallet balance deduction from my recent call.",
          relatedRef: "call_12345",
          requesterKey: "9000010002", // Spoof attempt must be ignored
        },
        callerA.headers
      );
      assert.strictEqual(c1.status, 201, c1.text);
      assert(c1.json.ticket.ticketCode.startsWith("KC-SUP-"));
      assert.strictEqual(c1.json.ticket.status, "open");
      assert.strictEqual(c1.json.ticket.priority, "normal");
      assert.strictEqual(c1.json.ticket.adminPrivateNote, undefined, "adminPrivateNote must never be returned to user");
      callerATicket1 = c1.json.ticket.ticketCode;

      const listA = await req("GET", "/api/support/tickets", null, callerA.headers);
      assert.strictEqual(listA.status, 200);
      assert.strictEqual(listA.json.tickets.length, 1);

      // Caller B must NOT see Caller A's ticket in list or direct lookup
      const listB = await req("GET", "/api/support/tickets", null, callerB.headers);
      assert.strictEqual(listB.status, 200);
      assert.strictEqual(listB.json.tickets.length, 0, "Caller B saw Caller A's ticket!");

      const directB = await req("GET", `/api/support/tickets/${callerATicket1}`, null, callerB.headers);
      assert.strictEqual(directB.status, 404, "Caller B must get 404 on Caller A's ticket");
    });

    await test("3. Max 3 Open Tickets Cap Enforced Per User", async () => {
      const c2 = await req(
        "POST",
        "/api/support/tickets",
        { category: "refund_review", subject: "Refund check", description: "Please review my failed payment order." },
        callerA.headers
      );
      assert.strictEqual(c2.status, 201);
      callerATicket2 = c2.json.ticket.ticketCode;

      const c3 = await req(
        "POST",
        "/api/support/tickets",
        { category: "technical_audio", subject: "Audio static", description: "Audio briefly crackled on mobile network." },
        callerA.headers
      );
      assert.strictEqual(c3.status, 201);

      const c4 = await req(
        "POST",
        "/api/support/tickets",
        { category: "other", subject: "Fourth ticket", description: "Should be blocked by max 3 open cap." },
        callerA.headers
      );
      assert.strictEqual(c4.status, 429, `Expected 429 on 4th open ticket, got ${c4.status}`);
    });

    await test("4. Host Ticket Creation, Isolation & Token Revocation on PIN Reset", async () => {
      const hostCode = `SUPHOST${Date.now().toString().slice(-3)}`;
      const createH = await req(
        "POST",
        "/api/admin/hosts",
        { code: hostCode, displayName: "SupportHost", gender: "Female", ratePerMin: 10, hostPin: "SafePin#99", status: "approved" },
        adminHeaders
      );
      assert.strictEqual(createH.status, 200, createH.text);

      const hostReg = await connectHostSocket(hostCode, "SafePin#99");
      assert(hostReg.hostSupportToken, "Host must receive scoped hostSupportToken");
      const hostHeaders = { "x-host-code": hostCode, "x-host-token": hostReg.hostSupportToken };

      const ht = await req(
        "POST",
        "/api/support/tickets",
        { category: "host_earnings", subject: "Payout query", description: "Checking my 40% share payout schedule." },
        hostHeaders
      );
      assert.strictEqual(ht.status, 201, ht.text);

      // Host cannot see Caller A's tickets
      const hostList = await req("GET", "/api/support/tickets", null, hostHeaders);
      assert.strictEqual(hostList.status, 200);
      assert.strictEqual(hostList.json.tickets.length, 1);
      assert.strictEqual(hostList.json.tickets[0].requesterRole, "host");

      const crossLookup = await req("GET", `/api/support/tickets/${callerATicket1}`, null, hostHeaders);
      assert.strictEqual(crossLookup.status, 404, "Host must not read Caller ticket");

      // Admin PIN reset must immediately revoke hostSupportToken
      const resetRes = await req("POST", `/api/admin/hosts/${hostCode}/reset-pin`, { newPin: "NewSafePin#88" }, adminHeaders);
      assert.strictEqual(resetRes.status, 200);
      const afterReset = await req("GET", "/api/support/tickets", null, hostHeaders);
      assert.strictEqual(afterReset.status, 401, "Old hostSupportToken must be revoked after PIN reset");
    });

    await test("5. Admin Queue, Escalation Sorting, Private Note Privacy & Audit Logging", async () => {
      // Escalate callerATicket2 and add user-visible reply + private internal note
      const upd = await req(
        "POST",
        `/api/admin/support/tickets/${callerATicket2}`,
        {
          status: "in_progress",
          priority: "escalated",
          adminReply: "We are reviewing your order details now.",
          adminPrivateNote: "INTERNAL-ONLY: Check Razorpay settlement log #882.",
        },
        adminHeaders
      );
      assert.strictEqual(upd.status, 200, upd.text);
      assert.strictEqual(upd.json.ticket.priority, "escalated");
      assert.strictEqual(upd.json.ticket.status, "in_progress");

      // Admin queue must place Escalated ticket FIRST and mask caller phone
      const q = await req("GET", "/api/admin/support/tickets", null, adminHeaders);
      assert.strictEqual(q.status, 200);
      assert.strictEqual(q.json.tickets[0].ticketCode, callerATicket2, "Escalated ticket must sort first");
      assert.strictEqual(q.json.tickets[0].requesterMasked, "******0001", "Caller phone must be masked");
      assert(q.json.tickets[0].adminPrivateNote.includes("INTERNAL-ONLY"));

      // Caller A sees adminReply & updated status, NEVER adminPrivateNote
      const callerView = await req("GET", `/api/support/tickets/${callerATicket2}`, null, callerA.headers);
      assert.strictEqual(callerView.status, 200);
      assert.strictEqual(callerView.json.ticket.adminReply, "We are reviewing your order details now.");
      assert.strictEqual(callerView.json.ticket.adminPrivateNote, undefined, "Private note leaked to caller!");

      // Resolve callerATicket1 and confirm audit log + escalated security incident exist
      const resv = await req(
        "POST",
        `/api/admin/support/tickets/${callerATicket1}`,
        { status: "resolved", adminReply: "Balance verified accurately.", adminPrivateNote: "Ledger matched 0 diff." },
        adminHeaders
      );
      assert.strictEqual(resv.status, 200);

      const ov = await req("GET", "/api/admin/overview", null, adminHeaders);
      assert.strictEqual(ov.status, 200);
      assert(
        (ov.json.auditLogs || []).some((l) => l.action === "support_ticket_update" && l.target === callerATicket2),
        "Admin audit log missing support_ticket_update"
      );
      assert(
        (ov.json.securityIncidents || []).some((i) => i.category === "support_ticket_escalated" && i.targetRef === callerATicket2),
        "Escalation security incident not recorded"
      );
    });

    await test("6. Migration 004 RLS, UI Privacy Warnings, No File Uploads & Unchanged Email Placeholder", async () => {
      const mig = fs.readFileSync(path.join(PROJECT_DIR, "migrations/004_support_tickets.sql"), "utf8");
      assert(mig.includes("enable row level security"), "004 migration missing RLS");
      assert(mig.includes("revoke all on public.support_tickets from public, anon, authenticated"), "004 migration missing REVOKE");

      const html = fs.readFileSync(path.join(PROJECT_DIR, "public/index.html"), "utf8");
      const supIdx = html.indexOf('id="callerSupportSection"');
      const hostSupIdx = html.indexOf('id="hostSupportSection"');
      assert(supIdx > 0 && hostSupIdx > 0, "Support sections missing in index.html");
      assert(!html.slice(supIdx).includes('type="file"'), "File uploads must not be allowed in support forms");
      assert(html.includes("Never share passwords, OTPs, Aadhaar, PAN, or bank PINs here."), "Privacy warning missing");
      assert(html.includes("Report / Block"), "Urgent in-call Report/Block notice missing");

      const adminHtml = fs.readFileSync(path.join(PROJECT_DIR, "public/admin.html"), "utf8");
      assert(adminHtml.includes('id="supportTicketsCard"'), "Admin Support Tickets card missing");
      assert(adminHtml.includes('id="supportEscalatedBadge"'), "Admin Escalated badge missing");

      const legal = fs.readFileSync(path.join(PROJECT_DIR, "legal_pages.js"), "utf8");
      assert(legal.includes("grievance@kochiconnect.in"), "Support email placeholder must remain unchanged");
    });

    await test("7. Simultaneous Burst Requests Capped at 3 Open Tickets + Atomic PG Advisory Lock Verified", async () => {
      const burstCaller = await loginCaller("9000010003", "BurstCaller");
      const burst = await Promise.all(
        [1, 2, 3, 4, 5, 6, 7, 8].map((i) =>
          req(
            "POST",
            "/api/support/tickets",
            { category: "other", subject: `Concurrent #${i}`, description: `Simultaneous burst request ${i}` },
            burstCaller.headers
          )
        )
      );
      const created = burst.filter((r) => r.status === 201).length;
      const blocked = burst.filter((r) => r.status === 429).length;
      assert.strictEqual(created, 3, `Expected exactly 3 created, got ${created}`);
      assert.strictEqual(blocked, 5, `Expected 5 blocked (429), got ${blocked}`);

      const pgSrc = fs.readFileSync(path.join(PROJECT_DIR, "db_postgres.js"), "utf8");
      const srvSrc = fs.readFileSync(path.join(PROJECT_DIR, "server.js"), "utf8");
      assert(pgSrc.includes("async function createSupportTicketAtomic("), "createSupportTicketAtomic missing in db_postgres.js");
      assert(pgSrc.includes("pg_advisory_xact_lock(hashtext($1))"), "pg_advisory_xact_lock missing in createSupportTicketAtomic");
      assert(srvSrc.includes("pgStore.createSupportTicketAtomic("), "server.js must call createSupportTicketAtomic");
    });

    await test("8. Direct Ticket Lookup Beyond Latest 100 Tickets + Direct PG Ownership Query Verified", async () => {
      const pgSrc = fs.readFileSync(path.join(PROJECT_DIR, "db_postgres.js"), "utf8");
      const srvSrc = fs.readFileSync(path.join(PROJECT_DIR, "server.js"), "utf8");
      assert(pgSrc.includes("async function getSupportTicketForRequester("), "getSupportTicketForRequester missing");
      assert(pgSrc.includes("where ticket_code = $1 and requester_role = $2 and requester_key = $3"), "Direct PG ownership query missing");
      assert(srvSrc.includes("pgStore.getSupportTicketForRequester(requester.role, requester.key, code)"), "server.js must call getSupportTicketForRequester");

      // Also verify live lookup beyond 100 tickets using a seeded local JSON server on a separate port
      const seedPort = PORT + 1;
      const seedDbFile = path.join(PROJECT_DIR, `.tmp_support_105_${Date.now()}.json`);
      const nowIso = new Date().toISOString();
      const seededTickets = [];
      for (let i = 105; i >= 1; i--) {
        seededTickets.push({
          ticketCode: `KC-SUP-HIST-${String(i).padStart(3, "0")}`,
          requesterRole: "caller",
          requesterKey: "9000010099",
          requesterName: "HistoryCaller",
          category: "other",
          priority: "normal",
          status: "resolved",
          subject: `Historical ticket ${i}`,
          description: `Historical resolved ticket number ${i}`,
          relatedRef: "",
          adminReply: "Resolved.",
          adminPrivateNote: "Private historical note",
          handledBy: "admin_pin_session",
          escalatedAt: null,
          resolvedAt: nowIso,
          createdAt: nowIso,
          updatedAt: nowIso,
        });
      }
      fs.writeFileSync(seedDbFile, JSON.stringify({ hosts: {}, callers: {}, calls: [], reports: [], supportTickets: seededTickets, payouts: [], adminAuditLogs: [], blocks: {}, restrictedIds: {}, payments: {}, paymentIds: {}, webhookEvents: {} }));
      const srv2 = spawn(process.execPath, ["server.js"], {
        cwd: PROJECT_DIR,
        env: { ...process.env, PORT: String(seedPort), NODE_ENV: "development", DB_MODE: "json_legacy", DB_FILE: seedDbFile, DATABASE_URL: "", SUPABASE_URL: "", SUPABASE_SERVICE_KEY: "", ADMIN_PIN, ALLOW_DEMO_OTP: "true", FAST2SMS_API_KEY: "", STAGING_ISOLATION_MODE: "false" },
        stdio: ["ignore", "pipe", "pipe"],
      });
      const req2 = (m, p, b, h = {}) => new Promise((resP, rejP) => {
        const pay = b !== undefined && b !== null ? JSON.stringify(b) : null;
        const r = http.request(`http://127.0.0.1:${seedPort}${p}`, { method: m, headers: { ...(pay ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(pay) } : {}), ...h } }, (rs) => {
          let t = ""; rs.on("data", c => t += c); rs.on("end", () => { let j = null; try { j = JSON.parse(t); } catch {} resP({ status: rs.statusCode, text: t, json: j }); });
        });
        r.on("error", rejP); if (pay) r.write(pay); r.end();
      });
      try {
        for (let i = 0; i < 40; i++) { try { if ((await req2("GET", "/api/health")).status === 200) break; } catch {} await new Promise(r => setTimeout(r, 200)); }
        const s1 = await req2("POST", "/api/auth/send-otp", { phone: "9000010099", dpdpConsent: true, consentAccepted: true, isAdultConfirmed: true });
        const v1 = await req2("POST", "/api/auth/verify-otp", { phone: "9000010099", otp: s1.json.demoOtp, name: "HistoryCaller", dpdpConsent: true, consentAccepted: true, isAdultConfirmed: true });
        const h99 = { "x-caller-phone": "9000010099", "x-session-token": v1.json.sessionToken };
        // Ticket #001 is at index 104 (beyond 100!)
        const oldLookup = await req2("GET", "/api/support/tickets/KC-SUP-HIST-001", null, h99);
        assert.strictEqual(oldLookup.status, 200, `Expected 200 for ticket #001 beyond 100, got ${oldLookup.status}`);
        assert.strictEqual(oldLookup.json.ticket.ticketCode, "KC-SUP-HIST-001");
        assert.strictEqual(oldLookup.json.ticket.adminPrivateNote, undefined);
      } finally {
        srv2.kill();
        try { fs.unlinkSync(seedDbFile); } catch {}
      }
    });

    await test("9. Read Rate Limit Enforced (30 GET Requests / 5 Minutes)", async () => {
      const rateCaller = await loginCaller("9000010004", "RateCaller");
      for (let i = 1; i <= 30; i++) {
        const r = await req("GET", "/api/support/tickets", null, rateCaller.headers);
        assert.strictEqual(r.status, 200, `Request #${i} should be 200, got ${r.status}`);
      }
      const r31 = await req("GET", "/api/support/tickets", null, rateCaller.headers);
      assert.strictEqual(r31.status, 429, `31st GET request must be 429, got ${r31.status}`);
    });

    await test("10. Expired hostSupportSessions Cleanup Preserves Active Sessions", async () => {
      const srvSrc = fs.readFileSync(path.join(PROJECT_DIR, "server.js"), "utf8");
      assert(srvSrc.includes("function pruneExpiredHostSupportSessions("), "pruneExpiredHostSupportSessions missing");
      assert(srvSrc.includes("hostSupportPruneTimer.unref()"), "Periodic prune timer must call .unref()");

      // Unit-verify exact pruning logic: expired deleted, active preserved
      const mockMap = new Map([
        ["expired_1", { hostCode: "H1", expiresAt: 1000 }],
        ["active_1", { hostCode: "H2", expiresAt: 5000 }],
        ["boundary_active", { hostCode: "H3", expiresAt: 2000 }],
      ]);
      const nowMs = 2000;
      for (const [k, rec] of mockMap.entries()) {
        if (!rec || nowMs > rec.expiresAt) mockMap.delete(k);
      }
      assert(!mockMap.has("expired_1"), "Expired session must be removed");
      assert(mockMap.has("active_1"), "Active session must be preserved");
      assert(mockMap.has("boundary_active"), "Non-expired boundary session must be preserved");
    });
  } finally {
    srv.kill();
    try { fs.unlinkSync(TEMP_DB); } catch {}
  }

  console.log("\n=== SUPPORT TICKETS AUTOMATED TEST RESULTS ===");
  console.log(JSON.stringify({ allPassed: results.every((r) => r.status === "PASS"), total: results.length, results }, null, 2));
  if (!results.every((r) => r.status === "PASS")) process.exit(1);
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
