const fs = require("fs");
const path = require("path");
const { buildPgPoolConfig } = require("../db_postgres");

async function restoreSnapshotToSupabaseLegacy(snapshot, {
  supabaseUrl,
  supabaseKey,
  confirmOverwriteLegacy = false,
  fetchImpl = fetch,
} = {}) {
  if (!confirmOverwriteLegacy) {
    throw new Error("Refusing to overwrite Supabase public.kochiconnect_state without explicit --confirm-overwrite-legacy confirmation.");
  }
  const url = String(supabaseUrl || "").trim().replace(/\/+$/, "");
  const key = String(supabaseKey || "").trim();
  if (!url || !key) {
    throw new Error("SUPABASE_URL and SUPABASE_SERVICE_KEY are required when --to-supabase-legacy is used.");
  }
  const res = await fetchImpl(`${url}/rest/v1/kochiconnect_state`, {
    method: "POST",
    headers: {
      apikey: key,
      Authorization: `Bearer ${key}`,
      "Content-Type": "application/json",
      Prefer: "resolution=merge-duplicates",
    },
    body: JSON.stringify({ id: "main", data: snapshot }),
  });
  if (!res.ok) {
    throw new Error(`Failed to restore kochiconnect_state on Supabase (HTTP ${res.status}).`);
  }
  return true;
}

/**
 * Exports all PostgreSQL relational data back into the legacy JSON snapshot shape
 * for emergency rollback parity (`DB_MODE=json_legacy`) without losing post-cutover data.
 */
async function exportPostgresToSnapshot(client) {
  const [
    settingsRes,
    hostsRes,
    callersRes,
    callsRes,
    paymentsRes,
    webhookRes,
    payoutsRes,
    blocksRes,
    reportsRes,
    restrRes,
    auditRes,
  ] = await Promise.all([
    client.query("select value from public.app_settings where key = 'anon_token_secret'"),
    client.query("select * from public.hosts order by id asc"),
    client.query(
      `select u.phone, u.display_name, u.session_token_hash, w.balance, w.total_spent
       from public.users u
       join public.wallets w on w.user_id = u.id`
    ),
    client.query(
      `select c.*, u.phone as caller_phone
       from public.calls c
       join public.users u on u.id = c.caller_user_id
       order by c.created_at desc`
    ),
    client.query(
      `select p.*, u.phone
       from public.payments p
       join public.users u on u.id = p.user_id`
    ),
    client.query("select * from public.payment_webhook_events"),
    client.query(
      `select po.*, h.code as host_code, h.display_name as host_name
       from public.payouts po
       join public.hosts h on h.id = po.host_id
       order by po.created_at desc`
    ),
    client.query("select blocker_key, blocked_key from public.blocks"),
    client.query("select * from public.reports order by created_at desc"),
    client.query("select * from public.safety_restrictions"),
    client.query("select * from public.admin_audit_logs order by created_at desc limit 200"),
  ]);

  const hosts = {};
  for (const h of hostsRes.rows) {
    hosts[h.code] = {
      code: h.code,
      displayName: h.display_name,
      gender: h.gender,
      language: h.language,
      ratePerMin: Number(h.rate_per_min),
      status: h.status,
      statusReason: h.status_reason || "",
      statusUpdatedAt: h.status_updated_at,
      hostPinHash: h.pin_hash || "",
      upiId: h.upi_id || "",
      upiUpdatedAt: h.upi_updated_at,
      totalEarned: Number(h.total_earned),
      totalPaid: Number(h.total_paid),
      totalSeconds: Number(h.total_seconds),
      totalMinutes: Number(h.total_minutes),
    };
  }

  const callers = {};
  for (const c of callersRes.rows) {
    callers[c.phone] = {
      phone: c.phone,
      name: c.display_name,
      balance: Number(c.balance),
      totalSpent: Number(c.total_spent),
      sessionTokenHash: c.session_token_hash || undefined,
    };
  }

  const payments = {};
  const paymentIds = {};
  for (const p of paymentsRes.rows) {
    payments[p.razorpay_order_id] = {
      orderId: p.razorpay_order_id,
      phone: p.phone,
      amount: Number(p.amount_inr),
      currency: p.currency,
      credited: p.status === "captured",
      paymentId: p.razorpay_payment_id || null,
      createdAt: p.created_at,
      creditedAt: p.credited_at,
    };
    if (p.razorpay_payment_id) paymentIds[p.razorpay_payment_id] = p.razorpay_order_id;
  }

  const webhookEvents = {};
  for (const w of webhookRes.rows) {
    webhookEvents[w.event_id] = {
      orderId: w.razorpay_order_id,
      paymentId: w.razorpay_payment_id,
      processedAt: w.received_at,
    };
  }

  const blocks = {};
  for (const b of blocksRes.rows) {
    if (!blocks[b.blocker_key]) blocks[b.blocker_key] = [];
    blocks[b.blocker_key].push(b.blocked_key);
  }

  const restrictedIds = {};
  for (const r of restrRes.rows) {
    restrictedIds[r.target_id] = {
      reporters: r.reporters || [],
      restrictedUntil: r.restricted_until ? new Date(r.restricted_until).getTime() : 0,
      reason: r.reason || "",
      restrictedBy: r.restricted_by || "auto_safety",
      restrictedAt: r.restricted_at,
      unbannedBy: r.unbanned_by,
      unbannedAt: r.unbanned_at,
    };
  }

  return {
    anonSecret: settingsRes.rows[0]?.value?.secret || undefined,
    hosts,
    callers,
    calls: callsRes.rows.map((c) => ({
      id: c.external_call_id,
      callerPhone: c.caller_phone,
      callerName: c.caller_name_snapshot,
      hostName: c.host_name_snapshot,
      hostCode: c.host_code_snapshot,
      ratePerMin: Number(c.rate_per_min),
      status: c.status,
      durationSec: Number(c.duration_sec),
      totalCharged: Number(c.total_charged),
      hostEarned: Number(c.host_earned),
      startedAt: c.started_at,
      endedAt: c.ended_at,
    })),
    payouts: payoutsRes.rows.map((p) => ({
      id: `pg_po_${p.id}`,
      hostCode: p.host_code,
      hostName: p.host_name,
      upiId: p.upi_id_snapshot,
      amount: Number(p.amount),
      note: p.notes || "",
      settledBy: p.admin_actor,
      settledAt: p.created_at,
    })),
    reports: reportsRes.rows.map((r) => ({
      id: r.external_report_id || `pg_rep_${r.id}`,
      source: r.source,
      reporterName: r.reporter_name,
      reportedName: r.reported_name,
      reporterId: r.reporter_key,
      reportedId: r.reported_key,
      reportedIpKey: r.reported_ip_key,
      callId: r.external_call_id,
      reason: r.reason,
      status: r.status,
      reviewedBy: r.reviewed_by,
      reviewedAt: r.reviewed_at,
      reviewNote: r.review_note,
      createdAt: r.created_at,
    })),
    adminAuditLogs: auditRes.rows.map((a) => ({
      id: a.external_log_id || `pg_adm_${a.id}`,
      action: a.action,
      actor: a.actor,
      target: a.target,
      details: a.details,
      createdAt: a.created_at,
    })),
    blocks,
    restrictedIds,
    payments,
    paymentIds,
    webhookEvents,
  };
}

async function main() {
  const args = process.argv.slice(2);
  const toSupabaseLegacy = args.includes("--to-supabase-legacy");
  const confirmOverwriteLegacy = args.includes("--confirm-overwrite-legacy");
  if (toSupabaseLegacy && !confirmOverwriteLegacy) {
    throw new Error("Refusing to overwrite Supabase public.kochiconnect_state without --confirm-overwrite-legacy.");
  }
  if (!process.env.DATABASE_URL) {
    throw new Error("DATABASE_URL is required to export PostgreSQL state for rollback.");
  }
  const outIdx = args.indexOf("--out");
  const outPath = path.resolve(outIdx >= 0 && args[outIdx + 1] ? args[outIdx + 1] : path.join(__dirname, "..", "db.rollback.json"));

  const { Pool } = require("pg");
  const pool = new Pool(buildPgPoolConfig(process.env.DATABASE_URL));
  const client = await pool.connect();
  try {
    const snapshot = await exportPostgresToSnapshot(client);
    fs.writeFileSync(outPath, JSON.stringify(snapshot, null, 2), "utf8");
    console.log(`Rollback JSON exported to ${outPath}`);
    if (toSupabaseLegacy) {
      await restoreSnapshotToSupabaseLegacy(snapshot, {
        supabaseUrl: process.env.SUPABASE_URL,
        supabaseKey: process.env.SUPABASE_SERVICE_KEY,
        confirmOverwriteLegacy,
      });
      console.log("Rollback snapshot restored to Supabase public.kochiconnect_state (id='main').");
    }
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

module.exports = { exportPostgresToSnapshot, restoreSnapshotToSupabaseLegacy };
