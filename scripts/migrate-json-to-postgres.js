const fs = require("fs");
const path = require("path");
const { sha256Hex, buildPgPoolConfig } = require("../db_postgres");

async function fetchSupabaseLegacySnapshot({ supabaseUrl, supabaseKey, fetchImpl = fetch } = {}) {
  const url = String(supabaseUrl || "").trim().replace(/\/+$/, "");
  const key = String(supabaseKey || "").trim();
  if (!url || !key) {
    throw new Error("SUPABASE_URL and SUPABASE_SERVICE_KEY are required when migrating from Supabase kochiconnect_state.");
  }
  const res = await fetchImpl(`${url}/rest/v1/kochiconnect_state?id=eq.main&select=data`, {
    headers: {
      apikey: key,
      Authorization: `Bearer ${key}`,
    },
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch kochiconnect_state from Supabase (HTTP ${res.status}). Refusing to fall back to local db.json.`);
  }
  const rows = await res.json();
  if (!Array.isArray(rows) || rows.length === 0 || !rows[0]?.data || typeof rows[0].data !== "object") {
    throw new Error("Supabase kochiconnect_state (id='main') returned no snapshot data. Refusing to fall back to local db.json.");
  }
  return rows[0].data;
}

async function loadMigrationSnapshot({ args = [], fetchImpl = fetch, env = process.env } = {}) {
  if (args.includes("--from-supabase-legacy")) {
    return fetchSupabaseLegacySnapshot({
      supabaseUrl: env.SUPABASE_URL,
      supabaseKey: env.SUPABASE_SERVICE_KEY,
      fetchImpl,
    });
  }
  const srcIdx = args.indexOf("--source");
  const sourcePath = path.resolve(srcIdx >= 0 && args[srcIdx + 1] ? args[srcIdx + 1] : path.join(__dirname, "..", "db.json"));
  return JSON.parse(fs.readFileSync(sourcePath, "utf8"));
}

/**
 * Validates and summarizes a legacy JSON snapshot before/during migration to Phase 4A PostgreSQL.
 */
function buildMigrationPlan(snapshot) {
  const hosts = Object.values(snapshot?.hosts || {});
  const callers = Object.values(snapshot?.callers || {});
  const calls = Array.isArray(snapshot?.calls) ? snapshot.calls : [];
  const payments = Object.values(snapshot?.payments || {});
  const webhookEvents = Object.entries(snapshot?.webhookEvents || {});
  const payouts = Array.isArray(snapshot?.payouts) ? snapshot.payouts : [];
  const reports = Array.isArray(snapshot?.reports) ? snapshot.reports : [];
  const auditLogs = Array.isArray(snapshot?.adminAuditLogs) ? snapshot.adminAuditLogs : [];
  const restrictions = Object.entries(snapshot?.restrictedIds || {});
  const blocks = [];
  for (const [blocker, blockedList] of Object.entries(snapshot?.blocks || {})) {
    for (const blocked of Array.isArray(blockedList) ? blockedList : []) {
      if (blocker && blocked && blocker !== blocked) {
        blocks.push([blocker, blocked]);
      }
    }
  }

  const hostCodes = new Set(hosts.map((h) => String(h.code || "").toUpperCase()));
  const callerPhones = new Set(callers.map((c) => String(c.phone || "")));
  const missingCallerPhones = new Set();
  const missingHostCodes = new Set();
  for (const c of calls) {
    if (c.callerPhone && !callerPhones.has(c.callerPhone)) missingCallerPhones.add(c.callerPhone);
    if (c.hostCode && !hostCodes.has(String(c.hostCode).toUpperCase())) {
      missingHostCodes.add(String(c.hostCode).toUpperCase());
    }
  }

  return {
    counts: {
      hosts: hosts.length,
      callers: callers.length,
      calls: calls.length,
      payments: payments.length,
      webhookEvents: webhookEvents.length,
      payouts: payouts.length,
      blocks: blocks.length,
      reports: reports.length,
      safetyRestrictions: restrictions.length,
      adminAuditLogs: auditLogs.length,
    },
    totals: {
      walletBalanceSum: Number(callers.reduce((s, c) => s + Math.max(0, Number(c.balance || 0)), 0).toFixed(2)),
      hostEarnedSum: Number(hosts.reduce((s, h) => s + Math.max(0, Number(h.totalEarned || 0)), 0).toFixed(2)),
      hostPaidSum: Number(hosts.reduce((s, h) => s + Math.max(0, Number(h.totalPaid || 0)), 0).toFixed(2)),
      payoutSum: Number(payouts.reduce((s, p) => s + Math.max(0, Number(p.amount || 0)), 0).toFixed(2)),
    },
    orphans: {
      missingCallerPhones: [...missingCallerPhones],
      missingHostCodes: [...missingHostCodes],
      anonymousCallsCount: calls.filter((c) => !c.callerPhone).length,
    },
  };
}

/**
 * Idempotently migrates a JSON snapshot into Phase 4A PostgreSQL inside one transaction.
 */
async function migrateSnapshotToPostgres(snapshot, client) {
  const plan = buildMigrationPlan(snapshot);

  if (snapshot.anonSecret) {
    await client.query(
      `insert into public.app_settings(key, value)
       values ('anon_token_secret', jsonb_build_object('secret', $1::text))
       on conflict (key) do nothing`,
      [snapshot.anonSecret]
    );
  }

  const hostIdMap = new Map();
  for (const h of Object.values(snapshot.hosts || {})) {
    const code = String(h.code || "").trim().toUpperCase();
    if (!code) continue;
    const status = ["approved", "pending", "suspended", "rejected"].includes(h.status) ? h.status : "approved";
    const totalSeconds = Number.isFinite(Number(h.totalSeconds))
      ? Math.max(0, Math.round(Number(h.totalSeconds)))
      : Math.max(0, Math.round(Number(h.totalMinutes || 0) * 60));
    const earned = Number(Math.max(0, Number(h.totalEarned || 0)).toFixed(2));
    const paid = Number(Math.min(earned, Math.max(0, Number(h.totalPaid || 0))).toFixed(2));
    const rate = Math.min(500, Math.max(5, Number(Number(h.ratePerMin || 10).toFixed(2))));

    const res = await client.query(
      `insert into public.hosts(
         code, display_name, gender, language, rate_per_min, commission_rate,
         status, status_reason, status_updated_at, pin_hash, upi_id, upi_updated_at,
         total_earned, total_paid, total_seconds, is_active
       ) values ($1,$2,$3,$4,$5,0.4000,$6,$7,coalesce($8::timestamptz, now()),$9,$10,$11::timestamptz,$12,$13,$14,$15)
       on conflict (code) do update
       set display_name = excluded.display_name
       returning id`,
      [
        code,
        h.displayName || code,
        h.gender || "Female",
        h.language || "Malayalam / English",
        rate,
        status,
        h.statusReason || "",
        h.statusUpdatedAt || null,
        h.hostPinHash || "",
        h.upiId || "",
        h.upiUpdatedAt || null,
        earned,
        paid,
        totalSeconds,
        status === "approved",
      ]
    );
    hostIdMap.set(code, res.rows[0].id);
  }

  const userIdMap = new Map();
  for (const c of Object.values(snapshot.callers || {})) {
    const phone = String(c.phone || "").trim();
    if (!phone) continue;
    const tokenHash = c.sessionTokenHash || (c.sessionToken ? sha256Hex(c.sessionToken) : null);
    const uRes = await client.query(
      `insert into public.users(phone, display_name, session_token_hash, session_token_updated_at)
       values ($1, $2, $3::text, case when $3::text is not null then now() else null end)
       on conflict (phone) do update
       set display_name = excluded.display_name,
           session_token_hash = coalesce(excluded.session_token_hash, public.users.session_token_hash)
       returning id`,
      [phone, c.name || `User${phone.slice(-4)}`, tokenHash]
    );
    const userId = uRes.rows[0].id;
    userIdMap.set(phone, userId);

    const spent = Number(Math.max(0, Number(c.totalSpent || 0)).toFixed(2));
    await client.query(
      `insert into public.wallets(user_id, balance, total_spent, pre_migration_spent)
       values ($1, 0.00, $2, $2)
       on conflict (user_id) do nothing`,
      [userId, spent]
    );

    const bal = Number(Math.max(0, Number(c.balance || 0)).toFixed(2));
    if (bal > 0) {
      await client.query(
        "select * from public.credit_wallet_atomic($1, $2, 'migration_opening', $3)",
        [phone, bal, `mig_open_${phone}`]
      );
    }
  }

  for (const p of Object.values(snapshot.payments || {})) {
    const userId = userIdMap.get(p.phone);
    if (!userId || !p.orderId) continue;
    const amt = Number(Number(p.amount || 0).toFixed(2));
    const paise = Math.round(amt * 100);
    const captured = Boolean(p.credited && p.paymentId);
    await client.query(
      `insert into public.payments(
         user_id, razorpay_order_id, razorpay_payment_id, amount_inr, amount_paise,
         currency, status, signature_verified, credited_at, created_at
       ) values ($1,$2,$3,$4,$5,'INR',$6,$7,$8::timestamptz,coalesce($9::timestamptz, now()))
       on conflict (razorpay_order_id) do nothing`,
      [
        userId,
        p.orderId,
        captured ? p.paymentId : null,
        amt,
        paise,
        captured ? "captured" : "created",
        captured,
        captured ? (p.creditedAt || p.createdAt || new Date().toISOString()) : null,
        p.createdAt || null,
      ]
    );
  }

  for (const [evtId, evt] of Object.entries(snapshot.webhookEvents || {})) {
    if (!evtId || !evt?.orderId || !evt?.paymentId) continue;
    await client.query(
      `insert into public.payment_webhook_events(event_id, razorpay_order_id, razorpay_payment_id, event_type, received_at)
       values ($1,$2,$3,'payment.captured',coalesce($4::timestamptz, now()))
       on conflict (event_id) do nothing`,
      [evtId, evt.orderId, evt.paymentId, evt.processedAt || null]
    );
  }

  const callIdMap = new Map();
  for (const call of Array.isArray(snapshot.calls) ? snapshot.calls : []) {
    const extCallId = call?.id || call?.callId;
    if (!extCallId) continue;
    let uid = userIdMap.get(call.callerPhone);
    if (!uid) {
      const fallbackPhone = call.callerPhone || "0000000000";
      const uRes = await client.query(
        `insert into public.users(phone, display_name)
         values ($1, $2) on conflict (phone) do update set display_name = excluded.display_name returning id`,
        [fallbackPhone, call.callerName || "Migrated Caller"]
      );
      uid = uRes.rows[0].id;
      userIdMap.set(fallbackPhone, uid);
      await client.query("insert into public.wallets(user_id, balance) values ($1, 0.00) on conflict do nothing", [uid]);
    }
    let hid = hostIdMap.get(String(call.hostCode || "").toUpperCase());
    if (!hid) {
      const fallbackCode = String(call.hostCode || "LEGACY-HOST").toUpperCase();
      const hRes = await client.query(
        `insert into public.hosts(code, display_name, status, is_active)
         values ($1, $2, 'rejected', false) on conflict (code) do update set display_name = excluded.display_name returning id`,
        [fallbackCode, call.hostName || "Archived Host"]
      );
      hid = hRes.rows[0].id;
      hostIdMap.set(fallbackCode, hid);
    }

    let status = String(call.status || "ended");
    if (status === "ringing") status = "no_answer";
    else if (status === "connecting") status = "media_failed";
    else if (status === "active") status = "disconnected";

    const endedAt = call.endedAt || call.startedAt || new Date().toISOString();
    const cRes = await client.query(
      `insert into public.calls(
         external_call_id, caller_user_id, host_id, caller_name_snapshot, host_name_snapshot,
         host_code_snapshot, rate_per_min, commission_rate, status, duration_sec,
         total_charged, host_earned, started_at, ended_at
       ) values ($1,$2,$3,$4,$5,$6,$7,0.4000,$8,$9,$10,$11,$12::timestamptz,$13::timestamptz)
       on conflict (external_call_id) do nothing
       returning id`,
      [
        extCallId,
        uid,
        hid,
        call.callerName || "Caller",
        call.hostName || "Host",
        String(call.hostCode || "").toUpperCase(),
        Math.min(500, Math.max(5, Number(call.ratePerMin || 10))),
        status,
        Math.max(0, Math.round(Number(call.durationSec || 0))),
        Number(Math.max(0, Number(call.totalCharged || 0)).toFixed(2)),
        Number(Math.max(0, Number(call.hostEarned || 0)).toFixed(2)),
        call.startedAt || null,
        endedAt,
      ]
    );
    let insertedCallId = cRes.rows[0]?.id;
    if (!insertedCallId) {
      const existingCall = await client.query("select id from public.calls where external_call_id = $1", [extCallId]);
      insertedCallId = existingCall.rows[0]?.id;
    }
    if (insertedCallId) callIdMap.set(extCallId, insertedCallId);
  }

  for (const po of Array.isArray(snapshot.payouts) ? snapshot.payouts : []) {
    const hid = hostIdMap.get(String(po.hostCode || "").toUpperCase());
    if (!hid || !po.amount || !po.upiId) continue;
    await client.query(
      `insert into public.payouts(
         host_id, amount, upi_id_snapshot, payout_type, status,
         idempotency_key, admin_actor, notes, created_at
       ) values ($1,$2,$3,'marked_paid','marked_paid',$4,$5,$6,coalesce($7::timestamptz, now()))
       on conflict (idempotency_key) do nothing`,
      [
        hid,
        Number(Number(po.amount).toFixed(2)),
        po.upiId,
        `legacy_${po.id || `${po.hostCode}_${po.settledAt}`}`,
        po.settledBy || "admin_pin_session",
        po.note || "Legacy migrated payout",
        po.settledAt || null,
      ]
    );
  }

  for (const [blocker, blockedList] of Object.entries(snapshot.blocks || {})) {
    for (const blocked of Array.isArray(blockedList) ? blockedList : []) {
      if (blocker && blocked && blocker !== blocked) {
        await client.query(
          "insert into public.blocks(blocker_key, blocked_key) values ($1,$2) on conflict do nothing",
          [blocker, blocked]
        );
      }
    }
  }

  for (const r of Array.isArray(snapshot.reports) ? snapshot.reports : []) {
    if (!r?.id) continue;
    await client.query(
      `insert into public.reports(
         external_report_id, source, call_id, external_call_id, reporter_key, reported_key,
         reported_ip_key, reporter_name, reported_name, reason, status, reviewed_by, reviewed_at, review_note, created_at
       ) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::timestamptz,$14,coalesce($15::timestamptz, now()))
       on conflict (external_report_id) do nothing`,
      [
        r.id,
        r.source === "stranger_chat" ? "stranger_chat" : "voice_call",
        r.callId ? callIdMap.get(r.callId) || null : null,
        r.callId || null,
        r.reporterId || "",
        r.reportedId || "",
        r.reportedIpKey || "",
        r.reporterName || "Anonymous",
        r.reportedName || "Stranger",
        r.reason || "Inappropriate behavior",
        ["pending", "reviewed", "dismissed", "action_taken"].includes(r.status) ? r.status : "pending",
        r.reviewedBy || null,
        r.reviewedAt || null,
        r.reviewNote || "",
        r.createdAt || null,
      ]
    );
  }

  for (const [targetId, rec] of Object.entries(snapshot.restrictedIds || {})) {
    if (!targetId || targetId.startsWith("stranger_sock:")) continue;
    const until = Number(rec?.restrictedUntil || 0) > 0 ? new Date(Number(rec.restrictedUntil)).toISOString() : null;
    await client.query(
      `insert into public.safety_restrictions(
         target_id, reporters, restricted_until, reason, restricted_by, restricted_at, unbanned_by, unbanned_at
       ) values ($1,$2,$3::timestamptz,$4,$5,$6::timestamptz,$7,$8::timestamptz)
       on conflict (target_id) do nothing`,
      [
        targetId,
        Array.isArray(rec?.reporters) ? rec.reporters : [],
        until,
        rec?.reason || "",
        rec?.restrictedBy || "auto_safety",
        rec?.restrictedAt || null,
        rec?.unbannedBy || null,
        rec?.unbannedAt || null,
      ]
    );
  }

  for (const log of Array.isArray(snapshot.adminAuditLogs) ? snapshot.adminAuditLogs : []) {
    if (!log?.id || !log?.action) continue;
    await client.query(
      `insert into public.admin_audit_logs(external_log_id, action, actor, target, details, created_at)
       values ($1,$2,$3,$4,$5,coalesce($6::timestamptz, now()))
       on conflict (external_log_id) do nothing`,
      [log.id, log.action, log.actor || "admin_pin_session", log.target || "", log.details || "", log.createdAt || null]
    );
  }

  return plan;
}

async function main() {
  const args = process.argv.slice(2);
  const dryRun = !args.includes("--apply");
  const snapshot = await loadMigrationSnapshot({ args });
  const plan = buildMigrationPlan(snapshot);
  console.log("Migration Plan Summary:", JSON.stringify(plan, null, 2));

  if (dryRun) {
    console.log("DRY-RUN ONLY: No database connection opened or modified. Pass --apply with DATABASE_URL to execute.");
    return;
  }

  if (!process.env.DATABASE_URL) {
    throw new Error("DATABASE_URL is required when --apply is passed.");
  }

  const { Pool } = require("pg");
  const pool = new Pool(buildPgPoolConfig(process.env.DATABASE_URL));
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await migrateSnapshotToPostgres(snapshot, client);
    const parity = await client.query(`
      select
        (select coalesce(sum(balance), 0) from public.wallets) as pg_wallet_sum,
        (select coalesce(sum(total_earned), 0) from public.hosts) as pg_host_earned_sum,
        (select coalesce(sum(total_paid), 0) from public.hosts) as pg_host_paid_sum
    `);
    const pRow = parity.rows[0];
    if (
      Number(Number(pRow.pg_wallet_sum).toFixed(2)) !== plan.totals.walletBalanceSum ||
      Number(Number(pRow.pg_host_earned_sum).toFixed(2)) !== plan.totals.hostEarnedSum ||
      Number(Number(pRow.pg_host_paid_sum).toFixed(2)) !== plan.totals.hostPaidSum
    ) {
      throw new Error(`Parity mismatch! Expected ${JSON.stringify(plan.totals)}, got ${JSON.stringify(pRow)}`);
    }
    await client.query("COMMIT");
    console.log("MIGRATION APPLIED AND PARITY VERIFIED.");
  } catch (err) {
    await client.query("ROLLBACK");
    throw err;
  } finally {
    client.release();
    await pool.end();
  }
}

if (require.main === module) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}

module.exports = {
  buildMigrationPlan,
  migrateSnapshotToPostgres,
  fetchSupabaseLegacySnapshot,
  loadMigrationSnapshot,
};
