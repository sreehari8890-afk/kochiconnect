const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

function sha256Hex(value) {
  return crypto.createHash("sha256").update(String(value || ""), "utf8").digest("hex");
}

function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ""), "utf8");
  const bufB = Buffer.from(String(b || ""), "utf8");
  if (bufA.length === 0 || bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function maskPhone(rawPhone) {
  const s = String(rawPhone || "");
  return s.length >= 4 ? `******${s.slice(-4)}` : s;
}

function resolvePgCaCert(connectionString = "") {
  const inlineCa = String(process.env.PG_CA_CERT || "").trim();
  if (inlineCa) {
    return inlineCa.replace(/\\n/g, "\n");
  }
  const explicitPath = String(process.env.PG_CA_CERT_PATH || "").trim();
  if (explicitPath && fs.existsSync(explicitPath)) {
    return fs.readFileSync(explicitPath, "utf8");
  }
  if (/supabase\.(co|com)/i.test(String(connectionString || ""))) {
    const supabaseCaPath = path.join(__dirname, "certs", "prod-ca-2021.crt");
    if (fs.existsSync(supabaseCaPath)) {
      return fs.readFileSync(supabaseCaPath, "utf8");
    }
  }
  return null;
}

function buildPgPoolConfig(connectionString) {
  const conn = String(connectionString || "").trim();
  if (!conn) {
    throw new Error("DATABASE_URL is required when DB_MODE=postgres");
  }
  const isLocal = /localhost|127\.0\.0\.1/i.test(conn);
  let ssl = false;
  if (!isLocal && process.env.PG_SSL !== "false") {
    const allowInsecure = process.env.PG_SSL_INSECURE === "true";
    const ca = resolvePgCaCert(conn);
    ssl = {
      rejectUnauthorized: !allowInsecure,
      ...(ca ? { ca } : {}),
    };
  }
  return {
    connectionString: conn,
    max: Number(process.env.PG_POOL_MAX || 15),
    idleTimeoutMillis: 30000,
    ssl,
  };
}

/**
 * Creates a parameterized PostgreSQL repository using the approved Phase 4A schema and RPCs.
 * Supports pool injection for offline/unit tests as well as real node-postgres Pool instances.
 */
function createPostgresStore(options = {}) {
  let pool = options.pool || null;

  function getPool() {
    if (pool) return pool;
    const { Pool } = require("pg");
    const connectionString = options.connectionString || process.env.DATABASE_URL;
    pool = new Pool(buildPgPoolConfig(connectionString));
    return pool;
  }

  async function query(sql, params = []) {
    return getPool().query(sql, params);
  }

  async function withTransaction(fn) {
    const client = await getPool().connect();
    try {
      await client.query("BEGIN");
      const res = await fn(client);
      await client.query("COMMIT");
      return res;
    } catch (err) {
      try {
        await client.query("ROLLBACK");
      } catch {}
      throw err;
    } finally {
      client.release();
    }
  }

  async function close() {
    if (pool && typeof pool.end === "function") {
      await pool.end();
      pool = null;
    }
  }

  async function recoverStaleCallsOnStartup() {
    const res = await query("select public.recover_stale_calls_on_startup() as closed_count");
    return Number(res.rows[0]?.closed_count || 0);
  }

  async function getOrCreateAnonSecret() {
    const envSecret = String(process.env.ANON_TOKEN_SECRET || "").trim();
    if (envSecret.length >= 32) return envSecret;

    const existing = await query("select value from public.app_settings where key = 'anon_token_secret'");
    const stored = existing.rows[0]?.value?.secret;
    if (typeof stored === "string" && stored.length >= 32) return stored;

    const generated = crypto.randomBytes(32).toString("hex");
    await query(
      `insert into public.app_settings(key, value)
       values ('anon_token_secret', jsonb_build_object('secret', $1::text))
       on conflict (key) do nothing`,
      [generated]
    );
    const reRead = await query("select value from public.app_settings where key = 'anon_token_secret'");
    return reRead.rows[0]?.value?.secret || generated;
  }

  async function getOtpChallenge(phone) {
    const res = await query(
      "select phone, otp_hash, expires_at, attempts, last_sent_at from public.otp_challenges where phone = $1",
      [phone]
    );
    return res.rows[0] || null;
  }

  async function upsertOtpChallenge({ phone, otp, expiresAtIso, lastSentAtIso }) {
    await query(
      `insert into public.otp_challenges(phone, otp_hash, expires_at, attempts, last_sent_at, updated_at)
       values ($1, $2, $3::timestamptz, 0, $4::timestamptz, now())
       on conflict (phone) do update
       set otp_hash = excluded.otp_hash,
           expires_at = excluded.expires_at,
           attempts = 0,
           last_sent_at = excluded.last_sent_at,
           updated_at = now()`,
      [phone, sha256Hex(otp), expiresAtIso, lastSentAtIso || new Date().toISOString()]
    );
  }

  async function incrementOtpAttempt(phone) {
    const res = await query(
      `update public.otp_challenges
       set attempts = attempts + 1, updated_at = now()
       where phone = $1
       returning attempts`,
      [phone]
    );
    return Number(res.rows[0]?.attempts || 0);
  }

  async function deleteOtpChallenge(phone) {
    await query("delete from public.otp_challenges where phone = $1", [phone]);
  }

  async function upsertCallerLogin({
    phone,
    displayName,
    sessionToken,
    signupBonus = 0,
    consentVersion = "",
    consentAcceptedAt = null,
    consentIpHash = "",
  }) {
    const tokenHash = sha256Hex(sessionToken);
    const withConsent = await hasConsentColumns();
    return withTransaction(async (client) => {
      const existing = await client.query(
        "select id, phone, display_name from public.users where phone = $1 for update",
        [phone]
      );
      let userId;
      let finalName;
      let isNew = false;

      if (existing.rows.length === 0) {
        isNew = true;
        finalName = displayName || `User${phone.slice(-4)}`;
        const uRes = withConsent
          ? await client.query(
              `insert into public.users(phone, display_name, session_token_hash, session_token_updated_at, consent_version, consent_accepted_at, consent_ip_hash)
               values ($1, $2, $3, now(), $4, $5, $6)
               returning id`,
              [phone, finalName, tokenHash, consentVersion || null, consentAcceptedAt || new Date().toISOString(), consentIpHash || null]
            )
          : await client.query(
              `insert into public.users(phone, display_name, session_token_hash, session_token_updated_at)
               values ($1, $2, $3, now())
               returning id`,
              [phone, finalName, tokenHash]
            );
        userId = uRes.rows[0].id;
        await client.query("insert into public.wallets(user_id, balance) values ($1, 0.00)", [userId]);
      } else {
        userId = existing.rows[0].id;
        finalName = displayName || existing.rows[0].display_name;
        if (withConsent && consentVersion) {
          await client.query(
            `update public.users
             set display_name = $2,
                 session_token_hash = $3,
                 session_token_updated_at = now(),
                 consent_version = $4,
                 consent_accepted_at = coalesce($5::timestamptz, now()),
                 consent_ip_hash = $6,
                 updated_at = now()
             where id = $1`,
            [userId, finalName, tokenHash, consentVersion, consentAcceptedAt, consentIpHash || null]
          );
        } else {
          await client.query(
            `update public.users
             set display_name = $2,
                 session_token_hash = $3,
                 session_token_updated_at = now(),
                 updated_at = now()
             where id = $1`,
            [userId, finalName, tokenHash]
          );
        }
      }

      if (isNew && Number(signupBonus) > 0) {
        await client.query(
          "select * from public.credit_wallet_atomic($1, $2, 'signup_bonus', $3)",
          [phone, Number(Number(signupBonus).toFixed(2)), `signup_bonus_${phone}`]
        );
      }

      const wRes = await client.query("select balance from public.wallets where user_id = $1", [userId]);
      return {
        userId,
        phone,
        name: finalName,
        balance: Number(wRes.rows[0]?.balance || 0),
        isNew,
      };
    });
  }

  const CALLER_SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
  let securityTableAvailable = null;
  let consentColumnsAvailable = null;

  async function hasConsentColumns() {
    if (consentColumnsAvailable !== null) return consentColumnsAvailable;
    try {
      const r = await query(
        "select count(*)::int as cnt from information_schema.columns where table_schema = 'public' and table_name = 'users' and column_name in ('consent_version', 'consent_accepted_at')"
      );
      consentColumnsAvailable = Number(r.rows[0]?.cnt || 0) >= 2;
    } catch {
      consentColumnsAvailable = false;
    }
    return consentColumnsAvailable;
  }

  async function hasSecurityIncidentsTable() {
    if (securityTableAvailable !== null) return securityTableAvailable;
    try {
      const r = await query("select to_regclass('public.security_incidents') as tbl");
      securityTableAvailable = Boolean(r.rows[0]?.tbl);
    } catch {
      securityTableAvailable = false;
    }
    return securityTableAvailable;
  }

  async function checkHealth() {
    await query("select 1 as ok");
    return true;
  }

  async function verifyCallerSession(phone, rawSessionToken) {
    if (!phone || !rawSessionToken) return null;
    const res = await query(
      `select u.id, u.phone, u.display_name, u.gender, u.language, u.session_token_hash, u.session_token_updated_at,
              w.id as wallet_id, w.balance, w.total_spent
       from public.users u
       join public.wallets w on w.user_id = u.id
       where u.phone = $1`,
      [phone]
    );
    const row = res.rows[0];
    if (!row || !row.session_token_hash) return null;
    if (!timingSafeEqualStr(sha256Hex(rawSessionToken), row.session_token_hash)) return null;
    if (row.session_token_updated_at) {
      const updatedMs = new Date(row.session_token_updated_at).getTime();
      if (Number.isFinite(updatedMs) && Date.now() - updatedMs > CALLER_SESSION_TTL_MS) {
        return null;
      }
    }
    return {
      id: row.id,
      phone: row.phone,
      name: row.display_name,
      gender: row.gender || "Any",
      language: row.language || "Malayalam / English",
      walletId: row.wallet_id,
      balance: Number(row.balance || 0),
      totalSpent: Number(row.total_spent || 0),
    };
  }

  async function revokeCallerSession(phone) {
    if (!phone) return false;
    const res = await query(
      "update public.users set session_token_hash = null, session_token_updated_at = null, updated_at = now() where phone = $1",
      [phone]
    );
    return res.rowCount > 0;
  }

  async function getCallerMyData(phone) {
    const withConsent = await hasConsentColumns();
    const uRes = await query(
      withConsent
        ? `select u.id, u.phone, u.display_name, u.gender, u.language, u.created_at,
                  u.consent_version, u.consent_accepted_at,
                  w.balance, w.total_credited, w.total_spent
           from public.users u
           join public.wallets w on w.user_id = u.id
           where u.phone = $1`
        : `select u.id, u.phone, u.display_name, u.gender, u.language, u.created_at,
                  w.balance, w.total_credited, w.total_spent
           from public.users u
           join public.wallets w on w.user_id = u.id
           where u.phone = $1`,
      [phone]
    );
    const u = uRes.rows[0];
    if (!u) return null;
    const [callsRes, payRes, txRes] = await Promise.all([
      query(
        `select external_call_id as id, host_name_snapshot as host_name, rate_per_min, status,
                duration_sec, total_charged, started_at, ended_at, created_at
         from public.calls
         where caller_user_id = $1
         order by created_at desc limit 50`,
        [u.id]
      ),
      query(
        `select razorpay_order_id, razorpay_payment_id, amount_inr, currency, status, created_at, credited_at
         from public.payments
         where user_id = $1
         order by created_at desc limit 50`,
        [u.id]
      ),
      query(
        `select tx_type, direction, amount, balance_before, balance_after, reference_id, created_at
         from public.transactions
         where user_id = $1
         order by created_at desc limit 50`,
        [u.id]
      ),
    ]);
    return {
      profile: {
        phoneMasked: maskPhone(u.phone),
        displayName: u.display_name,
        gender: u.gender,
        language: u.language,
        consentVersion: u.consent_version || null,
        consentAcceptedAt: u.consent_accepted_at || null,
        createdAt: u.created_at,
      },
      wallet: {
        balance: Number(Number(u.balance || 0).toFixed(2)),
        totalCredited: Number(Number(u.total_credited || 0).toFixed(2)),
        totalSpent: Number(Number(u.total_spent || 0).toFixed(2)),
      },
      calls: callsRes.rows.map((c) => ({
        id: c.id,
        hostName: c.host_name,
        ratePerMin: Number(c.rate_per_min),
        status: c.status,
        durationSec: Number(c.duration_sec || 0),
        totalCharged: Number(c.total_charged || 0),
        startedAt: c.started_at,
        endedAt: c.ended_at,
        createdAt: c.created_at,
      })),
      payments: payRes.rows.map((p) => ({
        orderId: p.razorpay_order_id,
        paymentId: p.razorpay_payment_id || "",
        amountInr: Number(p.amount_inr || 0),
        currency: p.currency || "INR",
        status: p.status,
        createdAt: p.created_at,
        creditedAt: p.credited_at,
      })),
      transactions: txRes.rows.map((t) => ({
        txType: t.tx_type,
        direction: t.direction,
        amount: Number(t.amount || 0),
        balanceBefore: Number(t.balance_before || 0),
        balanceAfter: Number(t.balance_after || 0),
        referenceId: t.reference_id || "",
        createdAt: t.created_at,
      })),
    };
  }

  async function updateCallerProfile({ phone, displayName, gender, language }) {
    const res = await query(
      `update public.users
       set display_name = $2,
           gender = $3,
           language = $4,
           updated_at = now()
       where phone = $1
       returning display_name, gender, language`,
      [phone, displayName, gender, language]
    );
    return res.rows[0] || null;
  }

  async function anonymizeCallerAccount(phone) {
    const anonPhone = `del_${sha256Hex(phone).slice(0, 14)}_${Date.now().toString(36)}`;
    const withConsent = await hasConsentColumns();
    return withTransaction(async (client) => {
      const uRes = await client.query("select id from public.users where phone = $1 for update", [phone]);
      if (uRes.rows.length === 0) return { ok: false, error: "Account not found." };
      const uid = uRes.rows[0].id;
      const actRes = await client.query(
        "select 1 from public.calls where caller_user_id = $1 and status in ('ringing','connecting','active') and ended_at is null limit 1",
        [uid]
      );
      if (actRes.rows.length > 0) {
        return { ok: false, error: "Cannot delete account while a call is active." };
      }
      await client.query(
        withConsent
          ? `update public.users
             set phone = $2,
                 display_name = 'Deleted User',
                 gender = 'Any',
                 language = 'Redacted',
                 session_token_hash = null,
                 session_token_updated_at = null,
                 consent_ip_hash = null,
                 updated_at = now()
             where id = $1`
          : `update public.users
             set phone = $2,
                 display_name = 'Deleted User',
                 gender = 'Any',
                 language = 'Redacted',
                 session_token_hash = null,
                 session_token_updated_at = null,
                 updated_at = now()
             where id = $1`,
        [uid, anonPhone]
      );
      await client.query("delete from public.otp_challenges where phone = $1", [phone]);
      return { ok: true, userId: uid };
    });
  }

  async function getHostMyData(hostCode) {
    const code = String(hostCode || "").trim().toUpperCase();
    const hRes = await query(
      `select id, code, display_name, rate_per_min, commission_rate, status, upi_id,
              total_earned, total_paid, total_seconds, total_minutes
       from public.hosts where code = $1`,
      [code]
    );
    const h = hRes.rows[0];
    if (!h) return null;
    const [callsRes, payoutsRes] = await Promise.all([
      query(
        `select external_call_id as id, caller_name_snapshot as caller_name, status,
                duration_sec, host_earned, ended_at, created_at
         from public.calls where host_id = $1 order by created_at desc limit 40`,
        [h.id]
      ),
      query(
        `select amount, upi_id_snapshot, payout_type, status, notes, created_at
         from public.payouts where host_id = $1 order by created_at desc limit 40`,
        [h.id]
      ),
    ]);
    return {
      host: {
        code: h.code,
        displayName: h.display_name,
        ratePerMin: Number(h.rate_per_min),
        commissionPct: Math.round(Number(h.commission_rate || 0.4) * 100),
        totalEarned: Number(h.total_earned || 0),
        totalPaid: Number(h.total_paid || 0),
        unpaid: Math.max(0, Number((Number(h.total_earned || 0) - Number(h.total_paid || 0)).toFixed(2))),
        totalMinutes: Number(h.total_minutes || 0),
      },
      calls: callsRes.rows.map((c) => ({
        id: c.id,
        callerName: c.caller_name,
        status: c.status,
        durationSec: Number(c.duration_sec || 0),
        hostEarned: Number(c.host_earned || 0),
        endedAt: c.ended_at,
        createdAt: c.created_at,
      })),
      payouts: payoutsRes.rows.map((p) => ({
        amount: Number(p.amount || 0),
        upiId: p.upi_id_snapshot,
        payoutType: p.payout_type,
        status: p.status,
        notes: p.notes || "",
        createdAt: p.created_at,
      })),
    };
  }

  async function recordSecurityIncident(incident) {
    if (!(await hasSecurityIncidentsTable())) return false;
    await query(
      `insert into public.security_incidents(
         external_incident_id, severity, category, title, summary,
         affected_system, account_affected, financial_affected,
         action_taken, ip_hash, target_ref, created_at
       ) values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,coalesce($12::timestamptz, now()))
       on conflict (external_incident_id) do nothing`,
      [
        incident.id,
        incident.severity,
        incident.category,
        incident.title,
        incident.summary || "",
        incident.affectedSystem || "api",
        Boolean(incident.accountAffected),
        Boolean(incident.financialAffected),
        incident.actionTaken || "Logged",
        incident.ipHash || "",
        incident.targetRef || "",
        incident.createdAt || null,
      ]
    );
    return true;
  }

  async function getSecurityIncidentsAdmin(limit = 60) {
    if (!(await hasSecurityIncidentsTable())) return [];
    const safeLimit = Math.max(1, Math.min(200, Number(limit) || 60));
    const res = await query(
      `select external_incident_id as id, severity, category, title, summary,
              affected_system, account_affected, financial_affected,
              action_taken, ip_hash, target_ref, created_at
       from public.security_incidents
       order by created_at desc limit $1`,
      [safeLimit]
    );
    return res.rows.map((r) => ({
      id: r.id,
      severity: r.severity,
      category: r.category,
      title: r.title,
      summary: r.summary,
      affectedSystem: r.affected_system,
      accountAffected: Boolean(r.account_affected),
      financialAffected: Boolean(r.financial_affected),
      actionTaken: r.action_taken,
      ipHash: r.ip_hash,
      targetRef: r.target_ref,
      createdAt: r.created_at,
    }));
  }

  async function creditDemoTopup({ phone, amount, idempotencyKey }) {
    const res = await query(
      "select * from public.credit_wallet_atomic($1, $2, 'demo_topup', $3)",
      [phone, Number(Number(amount).toFixed(2)), idempotencyKey]
    );
    const row = res.rows[0] || {};
    return {
      ok: Boolean(row.ok),
      balance: Number(row.new_balance || 0),
      alreadyProcessed: Boolean(row.already_processed),
      error: row.error_msg || null,
    };
  }

  async function createPaymentOrder({ phone, orderId, amountInr }) {
    const cleanAmt = Number(Number(amountInr).toFixed(2));
    const paise = Math.round(cleanAmt * 100);
    const uRes = await query("select id from public.users where phone = $1", [phone]);
    if (uRes.rows.length === 0) throw new Error("Caller not found");
    await query(
      `insert into public.payments(user_id, razorpay_order_id, amount_inr, amount_paise, currency, status)
       values ($1, $2, $3, $4, 'INR', 'created')`,
      [uRes.rows[0].id, orderId, cleanAmt, paise]
    );
  }

  async function getPaymentOrder(orderId) {
    const res = await query(
      `select p.id, p.user_id, p.razorpay_order_id, p.razorpay_payment_id,
              p.amount_inr, p.amount_paise, p.currency, p.status, u.phone
       from public.payments p
       join public.users u on u.id = p.user_id
       where p.razorpay_order_id = $1`,
      [orderId]
    );
    const row = res.rows[0];
    if (!row) return null;
    return {
      id: row.id,
      userId: row.user_id,
      orderId: row.razorpay_order_id,
      paymentId: row.razorpay_payment_id,
      amount: Number(row.amount_inr),
      amountPaise: Number(row.amount_paise),
      currency: row.currency,
      status: row.status,
      phone: row.phone,
    };
  }

  async function creditVerifiedPayment({
    orderId,
    paymentId,
    verifiedOrderId,
    paidAmountPaise,
    paidCurrency,
    paymentStatus,
    signatureVerified,
    source,
    webhookEventId = null,
    webhookEventType = "payment.captured",
    rawPayload = {},
  }) {
    const res = await query(
      "select * from public.verify_and_credit_razorpay_payment($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb)",
      [
        orderId,
        paymentId,
        verifiedOrderId,
        paidAmountPaise,
        paidCurrency,
        paymentStatus,
        Boolean(signatureVerified),
        source,
        webhookEventId,
        webhookEventType,
        JSON.stringify(rawPayload || {}),
      ]
    );
    const row = res.rows[0] || {};
    return {
      ok: Boolean(row.ok),
      creditedUserId: row.credited_user_id || null,
      balance: Number(row.new_balance || 0),
      alreadyCredited: Boolean(row.already_credited),
      error: row.error_msg || null,
    };
  }

  async function getHostByCode(code) {
    const res = await query(
      `select id, code, display_name, gender, language, rate_per_min, commission_rate,
              status, status_reason, status_updated_at, pin_hash, upi_id,
              total_earned, total_paid, total_seconds, total_minutes, is_active
       from public.hosts where code = $1`,
      [String(code || "").trim().toUpperCase()]
    );
    const r = res.rows[0];
    if (!r) return null;
    return {
      id: r.id,
      code: r.code,
      displayName: r.display_name,
      gender: r.gender,
      language: r.language,
      ratePerMin: Number(r.rate_per_min),
      commissionRate: Number(r.commission_rate),
      status: r.status,
      statusReason: r.status_reason,
      statusUpdatedAt: r.status_updated_at,
      hostPinHash: r.pin_hash,
      upiId: r.upi_id,
      totalEarned: Number(r.total_earned),
      totalPaid: Number(r.total_paid),
      totalSeconds: Number(r.total_seconds),
      totalMinutes: Number(r.total_minutes),
      isActive: Boolean(r.is_active),
    };
  }

  async function updateHostUpi(code, upiId) {
    await query(
      "update public.hosts set upi_id = $2, upi_updated_at = now(), updated_at = now() where code = $1",
      [String(code || "").trim().toUpperCase(), upiId]
    );
  }

  async function createCall({ externalCallId, callerPhone, hostCode, minTickSec = 10 }) {
    const res = await query(
      "select * from public.create_call_atomic($1,$2,$3,$4)",
      [externalCallId, callerPhone, hostCode, minTickSec]
    );
    const r = res.rows[0] || {};
    return {
      ok: Boolean(r.ok),
      callId: r.call_id || null,
      ratePerMin: Number(r.rate_per_min || 0),
      commissionRate: Number(r.commission_rate || 0.4),
      error: r.error_msg || null,
    };
  }

  async function transitionCallStatus(externalCallId, newStatus) {
    const res = await query(
      "select * from public.transition_call_status_atomic($1,$2)",
      [externalCallId, newStatus]
    );
    const r = res.rows[0] || {};
    return {
      ok: Boolean(r.ok),
      finalStatus: r.final_status || null,
      error: r.error_msg || null,
    };
  }

  async function debitCallTick({ phone, hostCode, externalCallId, tickSeconds, idempotencyKey }) {
    const res = await query(
      "select * from public.debit_call_tick_atomic($1,$2,$3,$4,$5)",
      [phone, hostCode, externalCallId, tickSeconds, idempotencyKey]
    );
    const r = res.rows[0] || {};
    return {
      ok: Boolean(r.ok),
      callerBalance: Number(r.caller_balance || 0),
      hostUnpaid: Number(r.host_unpaid || 0),
      chargedAmount: Number(r.charged_amount || 0),
      hostCut: Number(r.host_cut || 0),
      reason: r.reason || "error",
    };
  }

  async function isBlockedPair(keysA, keysB) {
    if (!keysA?.length || !keysB?.length) return false;
    const res = await query(
      `select 1 from public.blocks
       where (blocker_key = any($1::text[]) and blocked_key = any($2::text[]))
          or (blocker_key = any($2::text[]) and blocked_key = any($1::text[]))
       limit 1`,
      [keysA, keysB]
    );
    return res.rows.length > 0;
  }

  async function addBlocksBatch(pairs) {
    if (!Array.isArray(pairs) || pairs.length === 0) return;
    await withTransaction(async (client) => {
      for (const [blocker, blocked] of pairs) {
        if (!blocker || !blocked || blocker === blocked) continue;
        await client.query(
          "insert into public.blocks(blocker_key, blocked_key) values ($1,$2) on conflict do nothing",
          [blocker, blocked]
        );
      }
    });
  }

  async function findActiveRestriction(keys) {
    if (!Array.isArray(keys) || keys.length === 0) return null;
    const res = await query(
      `select target_id, restricted_until, reason, restricted_by
       from public.safety_restrictions
       where target_id = any($1::text[])
         and restricted_until is not null
         and restricted_until > now()
       order by restricted_until desc
       limit 1`,
      [keys]
    );
    const r = res.rows[0];
    if (!r) return null;
    return {
      id: r.target_id,
      restrictedUntil: new Date(r.restricted_until).getTime(),
      reason: r.reason,
      restrictedBy: r.restricted_by,
    };
  }

  async function recordAbuseReport(params) {
    const res = await query(
      "select * from public.record_abuse_report_and_autoban_atomic($1,$2,$3,$4,$5,$6,$7,$8,$9)",
      [
        params.externalReportId,
        params.source,
        params.reporterKey || "",
        params.reportedKey || "",
        params.reportedIpKey || "",
        params.externalCallId || null,
        params.reporterName || "Anonymous",
        params.reportedName || "Stranger",
        params.reason || "Inappropriate behavior",
      ]
    );
    return res.rows[0] || { ok: false };
  }

  async function appendAdminAuditLog({ externalLogId, action, actor, target = "", details = "" }) {
    await query(
      `insert into public.admin_audit_logs(external_log_id, action, actor, target, details)
       values ($1, $2, $3, $4, $5)`,
      [externalLogId, action, actor || "admin_pin_session", target, details]
    );
  }

  async function createHostAdmin({ code, displayName, gender, language, ratePerMin, pinHash, status = "approved", actor }) {
    const isActive = status === "approved";
    return withTransaction(async (client) => {
      const ins = await client.query(
        `insert into public.hosts(code, display_name, gender, language, rate_per_min, commission_rate, status, is_active, pin_hash)
         values ($1, $2, $3, $4, $5, 0.4000, $6, $7, $8)
         returning code, display_name, gender, language, rate_per_min, status, status_reason, upi_id, total_earned, total_paid, total_minutes`,
        [code, displayName, gender, language, ratePerMin, status, isActive, pinHash || ""]
      );
      await client.query(
        `insert into public.admin_audit_logs(external_log_id, action, actor, target, details)
         values ($1, 'host_create', $2, $3, $4)`,
        [`adm_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`, actor || "admin_pin_session", code, `₹${ratePerMin}/min (${status})`]
      );
      const r = ins.rows[0];
      return {
        code: r.code,
        displayName: r.display_name,
        gender: r.gender,
        language: r.language,
        ratePerMin: Number(r.rate_per_min),
        status: r.status,
        statusReason: r.status_reason,
        upiId: r.upi_id,
        totalEarned: Number(r.total_earned),
        totalPaid: Number(r.total_paid),
        totalMinutes: Number(r.total_minutes),
        hasPin: Boolean(pinHash),
      };
    });
  }

  async function updateHostStatusAdmin({ code, status, reason = "", actor }) {
    const isActive = status === "approved";
    return withTransaction(async (client) => {
      const upd = await client.query(
        `update public.hosts
         set status = $2,
             status_reason = $3,
             is_active = $4,
             status_updated_at = now(),
             updated_at = now()
         where code = $1
         returning code, display_name, gender, language, rate_per_min, status, status_reason, upi_id, total_earned, total_paid, total_minutes, pin_hash`,
        [code, status, reason, isActive]
      );
      if (upd.rows.length === 0) return null;
      await client.query(
        `insert into public.admin_audit_logs(external_log_id, action, actor, target, details)
         values ($1, 'host_status', $2, $3, $4)`,
        [
          `adm_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`,
          actor || "admin_pin_session",
          code,
          `${status}${reason ? `: ${reason}` : ""}`,
        ]
      );
      const r = upd.rows[0];
      return {
        code: r.code,
        displayName: r.display_name,
        gender: r.gender,
        language: r.language,
        ratePerMin: Number(r.rate_per_min),
        status: r.status,
        statusReason: r.status_reason,
        upiId: r.upi_id,
        totalEarned: Number(r.total_earned),
        totalPaid: Number(r.total_paid),
        totalMinutes: Number(r.total_minutes),
        hasPin: Boolean(r.pin_hash),
      };
    });
  }

  async function updateHostPinAdmin({ code, pinHash, actor }) {
    return withTransaction(async (client) => {
      const upd = await client.query(
        `update public.hosts
         set pin_hash = $2, updated_at = now()
         where code = $1
         returning code, display_name, gender, language, rate_per_min, status, status_reason, upi_id, total_earned, total_paid, total_minutes, pin_hash`,
        [code, pinHash]
      );
      if (upd.rows.length === 0) return null;
      await client.query(
        `insert into public.admin_audit_logs(external_log_id, action, actor, target, details)
         values ($1, 'host_pin_reset', $2, $3, 'Host PIN rotated by Admin (salted scrypt hash updated)')`,
        [
          `adm_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`,
          actor || "admin_pin_session",
          code,
        ]
      );
      const r = upd.rows[0];
      return {
        code: r.code,
        displayName: r.display_name,
        gender: r.gender,
        language: r.language,
        ratePerMin: Number(r.rate_per_min),
        status: r.status,
        statusReason: r.status_reason,
        upiId: r.upi_id,
        totalEarned: Number(r.total_earned),
        totalPaid: Number(r.total_paid),
        totalMinutes: Number(r.total_minutes),
        hasPin: Boolean(r.pin_hash),
      };
    });
  }

  async function updateHostRateAdmin({ code, ratePerMin, actor }) {
    return withTransaction(async (client) => {
      const prev = await client.query("select rate_per_min from public.hosts where code = $1 for update", [code]);
      if (prev.rows.length === 0) return null;
      const oldRate = Number(prev.rows[0].rate_per_min);
      const upd = await client.query(
        `update public.hosts
         set rate_per_min = $2, updated_at = now()
         where code = $1
         returning code, display_name, gender, language, rate_per_min, status, status_reason, upi_id, total_earned, total_paid, total_minutes, pin_hash`,
        [code, ratePerMin]
      );
      await client.query(
        `insert into public.admin_audit_logs(external_log_id, action, actor, target, details)
         values ($1, 'host_rate_update', $2, $3, $4)`,
        [
          `adm_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`,
          actor || "admin_pin_session",
          code,
          `₹${oldRate} -> ₹${ratePerMin}/min`,
        ]
      );
      const r = upd.rows[0];
      return {
        code: r.code,
        displayName: r.display_name,
        gender: r.gender,
        language: r.language,
        ratePerMin: Number(r.rate_per_min),
        status: r.status,
        statusReason: r.status_reason,
        upiId: r.upi_id,
        totalEarned: Number(r.total_earned),
        totalPaid: Number(r.total_paid),
        totalMinutes: Number(r.total_minutes),
        hasPin: Boolean(r.pin_hash),
      };
    });
  }

  async function updateHostPinAdmin({ code, pinHash, actor }) {
    return withTransaction(async (client) => {
      const upd = await client.query(
        `update public.hosts
         set pin_hash = $2, updated_at = now()
         where code = $1
         returning code, display_name, gender, language, rate_per_min, status, status_reason, upi_id, total_earned, total_paid, total_minutes, pin_hash`,
        [code, pinHash]
      );
      if (upd.rows.length === 0) return null;
      await client.query(
        `insert into public.admin_audit_logs(external_log_id, action, actor, target, details)
         values ($1, 'host_pin_reset', $2, $3, 'Host PIN rotated by Admin (salted scrypt hash updated)')`,
        [
          `adm_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`,
          actor || "admin_pin_session",
          code,
        ]
      );
      const r = upd.rows[0];
      return {
        code: r.code,
        displayName: r.display_name,
        gender: r.gender,
        language: r.language,
        ratePerMin: Number(r.rate_per_min),
        status: r.status,
        statusReason: r.status_reason,
        upiId: r.upi_id,
        totalEarned: Number(r.total_earned),
        totalPaid: Number(r.total_paid),
        totalMinutes: Number(r.total_minutes),
        hasPin: Boolean(r.pin_hash),
      };
    });
  }

  async function getWalletBalance(phone) {
    const cleanPhone = String(phone || "").trim();
    if (!cleanPhone) return 0;
    const res = await query(
      `select w.balance
       from public.users u
       join public.wallets w on w.user_id = u.id
       where u.phone = $1`,
      [cleanPhone]
    );
    if (res.rows.length === 0) return 0;
    return Math.max(0, Number(Number(res.rows[0].balance || 0).toFixed(2)));
  }

  async function recordHostPayoutAdmin({ hostCode, payoutType = "marked_paid", idempotencyKey, adminActor, externalRef = null, notes = "" }) {
    return withTransaction(async (client) => {
      const res = await client.query(
        "select * from public.record_host_payout_atomic($1,$2,$3,$4,$5,$6)",
        [hostCode, payoutType, idempotencyKey, adminActor || "admin_pin_session", externalRef, notes]
      );
      const r = res.rows[0] || {};
      if (!r.ok) {
        return { ok: false, error: r.error_msg || "Payout failed" };
      }
      if (!r.already_processed) {
        await client.query(
          `insert into public.admin_audit_logs(external_log_id, action, actor, target, details)
           values ($1, 'host_payout_settled', $2, $3, $4)`,
          [
            `adm_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`,
            adminActor || "admin_pin_session",
            hostCode,
            `₹${Number(r.paid_amount).toFixed(2)}`,
          ]
        );
      }
      return {
        ok: true,
        payoutId: r.payout_id,
        amount: Number(r.paid_amount),
        status: r.payout_status,
        totalEarned: Number(r.host_total_earned),
        totalPaid: Number(r.host_total_paid),
        alreadyProcessed: Boolean(r.already_processed),
      };
    });
  }

  async function banTargetAdmin({ targetId, reason, hours, alsoBanNetwork, reportIpTarget, actor }) {
    const until = new Date(Date.now() + hours * 3600 * 1000).toISOString();
    return withTransaction(async (client) => {
      await client.query(
        `insert into public.safety_restrictions(target_id, restricted_until, reason, restricted_by, restricted_at, updated_at)
         values ($1, $2::timestamptz, $3, $4, now(), now())
         on conflict (target_id) do update
         set restricted_until = excluded.restricted_until,
             reason = excluded.reason,
             restricted_by = excluded.restricted_by,
             restricted_at = now(),
             updated_at = now()`,
        [targetId, until, reason, actor || "admin_pin_session"]
      );

      let netBanned = null;
      if (alsoBanNetwork && reportIpTarget && reportIpTarget.startsWith("ip:")) {
        netBanned = reportIpTarget;
        await client.query(
          `insert into public.safety_restrictions(target_id, restricted_until, reason, restricted_by, restricted_at, updated_at)
           values ($1, $2::timestamptz, $3, $4, now(), now())
           on conflict (target_id) do update
           set restricted_until = excluded.restricted_until,
               reason = excluded.reason,
               restricted_by = excluded.restricted_by,
               restricted_at = now(),
               updated_at = now()`,
          [netBanned, until, `${reason} (network restriction)`, actor || "admin_pin_session"]
        );
      }

      await client.query(
        `update public.reports
         set status = 'action_taken', reviewed_by = $2, reviewed_at = now()
         where reported_key = $1 or ($3::text is not null and reported_ip_key = $3)`,
        [targetId, actor || "admin_pin_session", netBanned]
      );

      await client.query(
        `insert into public.admin_audit_logs(external_log_id, action, actor, target, details)
         values ($1, 'moderation_ban', $2, $3, $4)`,
        [`adm_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`, actor || "admin_pin_session", targetId, `${hours}h: ${reason}`]
      );

      return { restrictedUntil: new Date(until).getTime(), networkIdBanned: netBanned };
    });
  }

  async function unbanTargetAdmin({ targetId, actor }) {
    return withTransaction(async (client) => {
      const upd = await client.query(
        `update public.safety_restrictions
         set reporters = '{}'::text[],
             restricted_until = null,
             reason = '',
             unbanned_by = $2,
             unbanned_at = now(),
             updated_at = now()
         where target_id = $1
         returning id`,
        [targetId, actor || "admin_pin_session"]
      );
      if (upd.rows.length === 0) return false;
      await client.query(
        `insert into public.admin_audit_logs(external_log_id, action, actor, target, details)
         values ($1, 'moderation_unban', $2, $3, 'Restriction cleared')`,
        [`adm_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`, actor || "admin_pin_session", targetId]
      );
      return true;
    });
  }

  async function reviewReportAdmin({ reportId, status, reviewNote = "", actor }) {
    return withTransaction(async (client) => {
      const upd = await client.query(
        `update public.reports
         set status = $2, reviewed_by = $3, reviewed_at = now(), review_note = $4
         where external_report_id = $1 or id::text = $1
         returning external_report_id, status, reviewed_at`,
        [reportId, status, actor || "admin_pin_session", reviewNote]
      );
      if (upd.rows.length === 0) return null;
      await client.query(
        `insert into public.admin_audit_logs(external_log_id, action, actor, target, details)
         values ($1, 'moderation_review', $2, $3, $4)`,
        [`adm_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`, actor || "admin_pin_session", reportId, `${status}: ${reviewNote}`]
      );
      return {
        reportId: upd.rows[0].external_report_id || reportId,
        status: upd.rows[0].status,
        reviewedAt: upd.rows[0].reviewed_at,
      };
    });
  }

  async function countOpenSupportTickets(requesterRole, requesterKey) {
    const res = await query(
      `select count(*)::int as cnt
       from public.support_tickets
       where requester_role = $1 and requester_key = $2 and status = 'open'`,
      [String(requesterRole), String(requesterKey)]
    );
    return Number(res.rows[0]?.cnt || 0);
  }

  async function createSupportTicket({
    ticketCode,
    requesterRole,
    requesterKey,
    requesterName = "",
    category,
    subject,
    description,
    relatedRef = "",
  }) {
    const res = await query(
      `insert into public.support_tickets (
         ticket_code, requester_role, requester_key, requester_name,
         category, priority, status, subject, description, related_ref
       )
       values ($1, $2, $3, $4, $5, 'normal', 'open', $6, $7, $8)
       returning ticket_code, requester_role, requester_key, requester_name,
                 category, priority, status, subject, description, related_ref,
                 admin_reply, created_at, updated_at, resolved_at`,
      [
        String(ticketCode),
        String(requesterRole),
        String(requesterKey),
        String(requesterName || ""),
        String(category),
        String(subject),
        String(description),
        String(relatedRef || ""),
      ]
    );
    const r = res.rows[0];
    return {
      ticketCode: r.ticket_code,
      requesterRole: r.requester_role,
      category: r.category,
      priority: r.priority,
      status: r.status,
      subject: r.subject,
      description: r.description,
      relatedRef: r.related_ref || "",
      adminReply: r.admin_reply || "",
      createdAt: r.created_at,
      updatedAt: r.updated_at,
      resolvedAt: r.resolved_at || null,
    };
  }

  async function createSupportTicketAtomic({
    ticketCode,
    requesterRole,
    requesterKey,
    requesterName = "",
    category,
    subject,
    description,
    relatedRef = "",
    maxOpen = 3,
  }) {
    return withTransaction(async (client) => {
      const lockKey = `support_open:${String(requesterRole)}:${String(requesterKey)}`;
      await client.query(`select pg_advisory_xact_lock(hashtext($1))`, [lockKey]);
      const countRes = await client.query(
        `select count(*)::int as cnt
         from public.support_tickets
         where requester_role = $1 and requester_key = $2 and status = 'open'`,
        [String(requesterRole), String(requesterKey)]
      );
      const openCount = Number(countRes.rows[0]?.cnt || 0);
      if (openCount >= Number(maxOpen || 3)) {
        return { ok: false, code: "max_open_tickets", openCount };
      }
      const res = await client.query(
        `insert into public.support_tickets (
           ticket_code, requester_role, requester_key, requester_name,
           category, priority, status, subject, description, related_ref
         )
         values ($1, $2, $3, $4, $5, 'normal', 'open', $6, $7, $8)
         returning ticket_code, requester_role, requester_key, requester_name,
                   category, priority, status, subject, description, related_ref,
                   admin_reply, created_at, updated_at, resolved_at`,
        [
          String(ticketCode),
          String(requesterRole),
          String(requesterKey),
          String(requesterName || ""),
          String(category),
          String(subject),
          String(description),
          String(relatedRef || ""),
        ]
      );
      const r = res.rows[0];
      return {
        ok: true,
        ticket: {
          ticketCode: r.ticket_code,
          requesterRole: r.requester_role,
          category: r.category,
          priority: r.priority,
          status: r.status,
          subject: r.subject,
          description: r.description,
          relatedRef: r.related_ref || "",
          adminReply: r.admin_reply || "",
          createdAt: r.created_at,
          updatedAt: r.updated_at,
          resolvedAt: r.resolved_at || null,
        },
      };
    });
  }

  async function getSupportTicketForRequester(requesterRole, requesterKey, ticketCode) {
    const res = await query(
      `select ticket_code, requester_role, category, priority, status,
              subject, description, related_ref, admin_reply,
              created_at, updated_at, resolved_at
       from public.support_tickets
       where ticket_code = $1 and requester_role = $2 and requester_key = $3
       limit 1`,
      [String(ticketCode), String(requesterRole), String(requesterKey)]
    );
    if (res.rowCount === 0) return null;
    const r = res.rows[0];
    return {
      ticketCode: r.ticket_code,
      requesterRole: r.requester_role,
      category: r.category,
      priority: r.priority,
      status: r.status,
      subject: r.subject,
      description: r.description,
      relatedRef: r.related_ref || "",
      adminReply: r.admin_reply || "",
      createdAt: r.created_at,
      updatedAt: r.updated_at,
      resolvedAt: r.resolved_at || null,
    };
  }

  async function listSupportTicketsForRequester(requesterRole, requesterKey, limit = 50) {
    const res = await query(
      `select ticket_code, requester_role, category, priority, status,
              subject, description, related_ref, admin_reply,
              created_at, updated_at, resolved_at
       from public.support_tickets
       where requester_role = $1 and requester_key = $2
       order by created_at desc
       limit $3`,
      [String(requesterRole), String(requesterKey), Math.min(100, Math.max(1, Number(limit) || 50))]
    );
    return res.rows.map((r) => ({
      ticketCode: r.ticket_code,
      requesterRole: r.requester_role,
      category: r.category,
      priority: r.priority,
      status: r.status,
      subject: r.subject,
      description: r.description,
      relatedRef: r.related_ref || "",
      adminReply: r.admin_reply || "",
      createdAt: r.created_at,
      updatedAt: r.updated_at,
      resolvedAt: r.resolved_at || null,
    }));
  }

  async function listSupportTicketsAdmin(limit = 200) {
    const res = await query(
      `select ticket_code, requester_role, requester_key, requester_name,
              category, priority, status, subject, description, related_ref,
              admin_reply, admin_private_note, handled_by,
              escalated_at, resolved_at, created_at, updated_at
       from public.support_tickets
       order by
         case when priority = 'escalated' then 0 else 1 end,
         case when status = 'open' then 0 when status = 'in_progress' then 1 else 2 end,
         created_at desc
       limit $1`,
      [Math.min(300, Math.max(1, Number(limit) || 200))]
    );
    return res.rows.map((r) => ({
      ticketCode: r.ticket_code,
      requesterRole: r.requester_role,
      requesterMasked:
        r.requester_role === "caller"
          ? `******${String(r.requester_key || "").slice(-4)}`
          : String(r.requester_key || ""),
      requesterName: r.requester_name || "",
      category: r.category,
      priority: r.priority,
      status: r.status,
      subject: r.subject,
      description: r.description,
      relatedRef: r.related_ref || "",
      adminReply: r.admin_reply || "",
      adminPrivateNote: r.admin_private_note || "",
      handledBy: r.handled_by || "",
      escalatedAt: r.escalated_at || null,
      resolvedAt: r.resolved_at || null,
      createdAt: r.created_at,
      updatedAt: r.updated_at,
    }));
  }

  async function updateSupportTicketAdmin({
    ticketCode,
    status,
    priority,
    adminReply,
    adminPrivateNote,
    actor,
  }) {
    return withTransaction(async (client) => {
      const existingRes = await client.query(
        `select * from public.support_tickets where ticket_code = $1 for update`,
        [String(ticketCode)]
      );
      if (existingRes.rowCount === 0) return null;
      const cur = existingRes.rows[0];
      const nextStatus = status || cur.status;
      const nextPriority = priority || cur.priority;
      const nextReply = adminReply !== undefined ? String(adminReply) : cur.admin_reply;
      const nextNote = adminPrivateNote !== undefined ? String(adminPrivateNote) : cur.admin_private_note;
      const nextEscalatedAt =
        nextPriority === "escalated" ? cur.escalated_at || new Date().toISOString() : null;
      const nextResolvedAt =
        nextStatus === "resolved" ? cur.resolved_at || new Date().toISOString() : null;

      const updRes = await client.query(
        `update public.support_tickets
         set status = $2,
             priority = $3,
             admin_reply = $4,
             admin_private_note = $5,
             handled_by = $6,
             escalated_at = $7,
             resolved_at = $8,
             updated_at = now()
         where ticket_code = $1
         returning ticket_code, requester_role, requester_key, requester_name,
                   category, priority, status, subject, description, related_ref,
                   admin_reply, admin_private_note, handled_by,
                   escalated_at, resolved_at, created_at, updated_at`,
        [
          String(ticketCode),
          nextStatus,
          nextPriority,
          nextReply,
          nextNote,
          String(actor || "admin_pin_session"),
          nextEscalatedAt,
          nextResolvedAt,
        ]
      );
      const extLogId = `adm_sup_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`;
      const detailSummary = `status=${nextStatus}, priority=${nextPriority}${nextNote ? `, note=${nextNote.slice(0, 120)}` : ""}`;
      await client.query(
        `insert into public.admin_audit_logs (external_log_id, action, actor, target, details)
         values ($1, 'support_ticket_update', $2, $3, $4)`,
        [extLogId, String(actor || "admin_pin_session"), String(ticketCode), detailSummary]
      );
      const r = updRes.rows[0];
      return {
        ticketCode: r.ticket_code,
        requesterRole: r.requester_role,
        requesterMasked:
          r.requester_role === "caller"
            ? `******${String(r.requester_key || "").slice(-4)}`
            : String(r.requester_key || ""),
        requesterName: r.requester_name || "",
        category: r.category,
        priority: r.priority,
        status: r.status,
        subject: r.subject,
        description: r.description,
        relatedRef: r.related_ref || "",
        adminReply: r.admin_reply || "",
        adminPrivateNote: r.admin_private_note || "",
        handledBy: r.handled_by || "",
        escalatedAt: r.escalated_at || null,
        resolvedAt: r.resolved_at || null,
        createdAt: r.created_at,
        updatedAt: r.updated_at,
      };
    });
  }

  async function getAdminOverviewAdmin() {
    const hasSecTable = await hasSecurityIncidentsTable();
    const [
      revRes,
      hostsRes,
      callersRes,
      paymentsRes,
      paymentTotalsRes,
      payoutsRes,
      callsRes,
      reportsRes,
      pendingCountRes,
      restrRes,
      auditRes,
      reconcileRes,
      secRes,
    ] = await Promise.all([
      query("select coalesce(sum(total_charged), 0) as total_rev, coalesce(sum(host_earned), 0) as total_host_share from public.calls"),
      query(
        `select code, display_name, gender, language, rate_per_min, status, status_reason,
                upi_id, total_earned, total_paid, total_minutes, (pin_hash <> '') as has_pin
         from public.hosts order by id asc`
      ),
      query(
        `select u.phone, u.display_name, w.balance, w.total_spent,
                sr.restricted_until, sr.reason as restriction_reason
         from public.users u
         join public.wallets w on w.user_id = u.id
         left join public.safety_restrictions sr
           on sr.target_id = ('caller:' || u.phone) and sr.restricted_until > now()
         where u.phone !~ '^del_'
         order by u.id desc`
      ),
      query(
        `select p.razorpay_order_id, u.phone, p.amount_inr, p.currency, p.status,
                p.razorpay_payment_id, p.created_at, p.credited_at
         from public.payments p
         join public.users u on u.id = p.user_id
         order by p.created_at desc limit 150`
      ),
      query(
        `select coalesce(sum(amount_inr) filter (where status = 'captured'), 0) as captured_total,
                count(*) filter (where status <> 'captured')::int as pending_count
         from public.payments`
      ),
      query(
        `select po.id, h.code as host_code, h.display_name as host_name, po.upi_id_snapshot,
                po.amount, po.notes, po.admin_actor, po.created_at
         from public.payouts po
         join public.hosts h on h.id = po.host_id
         order by po.created_at desc limit 150`
      ),
      query(
        `select external_call_id as id, caller_name_snapshot as caller_name, host_name_snapshot as host_name,
                host_code_snapshot as host_code, rate_per_min, status, duration_sec,
                total_charged, host_earned, started_at, ended_at
         from public.calls order by created_at desc limit 150`
      ),
      query(
        `select coalesce(r.external_report_id, 'pg_rep_' || r.id::text) as id, r.source, r.reporter_name, r.reported_name,
                r.reporter_key, r.reported_key, r.reported_ip_key, r.external_call_id as call_id,
                r.reason, r.status, r.reviewed_by, r.reviewed_at, r.review_note, r.created_at,
                sr.restricted_until, sr.reason as restriction_reason
         from public.reports r
         left join public.safety_restrictions sr
           on sr.target_id = r.reported_key and sr.restricted_until > now()
         order by r.created_at desc limit 150`
      ),
      query("select count(*)::int as cnt from public.reports where status = 'pending'"),
      query(
        `select target_id as id, reason, restricted_until, restricted_by, restricted_at,
                coalesce(array_length(reporters, 1), 0) as reporter_count
         from public.safety_restrictions
         where restricted_until is not null and restricted_until > now()
         order by restricted_until desc`
      ),
      query(
        `select coalesce(external_log_id, 'pg_adm_' || id::text) as id, action, actor, target, details, created_at
         from public.admin_audit_logs
         order by created_at desc limit 60`
      ),
      query(
        `select count(*)::int as mismatches
         from public.wallets w
         left join (
           select wallet_id,
                  coalesce(sum(case when direction = 'debit' then -amount else amount end), 0) as ledger_sum
           from public.transactions
           group by wallet_id
         ) t on t.wallet_id = w.id
         where round(w.balance::numeric, 2) <> round(coalesce(t.ledger_sum, 0)::numeric, 2)`
      ),
      hasSecTable ? getSecurityIncidentsAdmin(60) : Promise.resolve([]),
    ]);

    const totalRevenue = Number(Number(revRes.rows[0]?.total_rev || 0).toFixed(2));
    const totalHostShare = Number(Number(revRes.rows[0]?.total_host_share || 0).toFixed(2));

    const hosts = hostsRes.rows.map((h) => {
      const earned = Number(h.total_earned || 0);
      const paid = Number(h.total_paid || 0);
      return {
        code: h.code,
        displayName: h.display_name,
        gender: h.gender,
        language: h.language,
        ratePerMin: Number(h.rate_per_min),
        status: h.status || "approved",
        statusReason: h.status_reason || "",
        hasPin: Boolean(h.has_pin),
        upiId: h.upi_id || "",
        totalEarned: Number(earned.toFixed(2)),
        totalPaid: Number(paid.toFixed(2)),
        totalMinutes: Number(h.total_minutes || 0),
        unpaid: Math.max(0, Number((earned - paid).toFixed(2))),
      };
    });

    const callers = callersRes.rows.map((c) => {
      const until = c.restricted_until ? new Date(c.restricted_until).getTime() : 0;
      return {
        id: `caller:${c.phone}`,
        phoneMasked: maskPhone(c.phone),
        name: c.display_name || "Caller",
        balance: Math.max(0, Number(Number(c.balance || 0).toFixed(2))),
        totalSpent: Math.max(0, Number(Number(c.total_spent || 0).toFixed(2))),
        isRestricted: until > Date.now(),
        restrictedUntil: until,
        restrictionReason: c.restriction_reason || "",
      };
    });

    const payments = paymentsRes.rows.map((p) => ({
      orderId: p.razorpay_order_id,
      phoneMasked: maskPhone(p.phone),
      amount: Number(p.amount_inr || 0),
      currency: p.currency || "INR",
      status: p.status === "captured" ? "captured" : "pending",
      paymentId: p.razorpay_payment_id || "",
      createdAt: p.created_at,
      creditedAt: p.credited_at,
    }));

    const payouts = payoutsRes.rows.map((p) => ({
      id: `pg_po_${p.id}`,
      hostCode: p.host_code,
      hostName: p.host_name,
      upiId: p.upi_id_snapshot,
      amount: Number(p.amount),
      note: p.notes || "",
      settledBy: p.admin_actor,
      settledAt: p.created_at,
    }));

    const calls = callsRes.rows.map((c) => ({
      id: c.id,
      callerName: c.caller_name,
      hostName: c.host_name,
      hostCode: c.host_code,
      ratePerMin: Number(c.rate_per_min),
      status: c.status,
      durationSec: Number(c.duration_sec || 0),
      totalCharged: Number(c.total_charged || 0),
      hostEarned: Number(c.host_earned || 0),
      startedAt: c.started_at,
      endedAt: c.ended_at,
    }));

    const reports = reportsRes.rows.map((r) => {
      const until = r.restricted_until ? new Date(r.restricted_until).getTime() : 0;
      return {
        id: r.id,
        source: r.source || "voice_call",
        sourceLabel: r.source === "stranger_chat" ? "Stranger Chat" : "Voice Call",
        reporterName: r.reporter_name,
        reportedName: r.reported_name,
        reporterId: r.reporter_key,
        reportedId: r.reported_key,
        reportedIpKey: r.reported_ip_key,
        callId: r.call_id,
        reason: r.reason,
        status: r.status || "pending",
        reviewedBy: r.reviewed_by,
        reviewedAt: r.reviewed_at,
        reviewNote: r.review_note || "",
        createdAt: r.created_at,
        isRestricted: until > Date.now(),
        restrictedUntil: until,
        restrictionReason: r.restriction_reason || "",
      };
    });

    const restrictions = restrRes.rows.map((r) => ({
      id: r.id,
      reason: r.reason || "Restricted",
      restrictedUntil: new Date(r.restricted_until).getTime(),
      restrictedBy: r.restricted_by || "auto_safety",
      restrictedAt: r.restricted_at,
      reporterCount: Number(r.reporter_count || 0),
    }));

    const auditLogs = auditRes.rows.map((a) => ({
      id: a.id,
      action: a.action,
      actor: a.actor,
      target: a.target,
      details: a.details || "",
      createdAt: a.created_at,
    }));

    return {
      totalRevenue,
      platformProfit: Number((totalRevenue - totalHostShare).toFixed(2)),
      totalHostShare,
      commissionRatePct: 40,
      stats: {
        totalWalletLiability: Number(callers.reduce((s, c) => s + c.balance, 0).toFixed(2)),
        totalUnpaidPayouts: Number(hosts.reduce((s, h) => s + h.unpaid, 0).toFixed(2)),
        totalPaidOut: Number(hosts.reduce((s, h) => s + h.totalPaid, 0).toFixed(2)),
        totalCallers: callers.length,
        totalHosts: hosts.length,
        pendingHosts: hosts.filter((h) => h.status === "pending").length,
        suspendedHosts: hosts.filter((h) => h.status === "suspended" || h.status === "rejected").length,
        pendingReports: Number(pendingCountRes.rows[0]?.cnt || 0),
        capturedPaymentsTotal: Number(Number(paymentTotalsRes.rows[0]?.captured_total || 0).toFixed(2)),
        pendingPaymentOrders: Number(paymentTotalsRes.rows[0]?.pending_count || 0),
        walletMismatches: Number(reconcileRes.rows[0]?.mismatches || 0),
      },
      hosts,
      callers,
      calls,
      payments,
      payouts,
      reports,
      restrictions,
      restrictedCount: restrictions.length,
      auditLogs,
      securityIncidents: Array.isArray(secRes) ? secRes : [],
    };
  }

  return {
    sha256Hex,
    timingSafeEqualStr,
    query,
    withTransaction,
    close,
    checkHealth,
    recoverStaleCallsOnStartup,
    getOrCreateAnonSecret,
    getOtpChallenge,
    upsertOtpChallenge,
    incrementOtpAttempt,
    deleteOtpChallenge,
    upsertCallerLogin,
    verifyCallerSession,
    revokeCallerSession,
    getCallerMyData,
    updateCallerProfile,
    anonymizeCallerAccount,
    getHostMyData,
    recordSecurityIncident,
    getSecurityIncidentsAdmin,
    getWalletBalance,
    creditDemoTopup,
    createPaymentOrder,
    getPaymentOrder,
    creditVerifiedPayment,
    getHostByCode,
    updateHostUpi,
    createCall,
    transitionCallStatus,
    debitCallTick,
    isBlockedPair,
    addBlocksBatch,
    findActiveRestriction,
    recordAbuseReport,
    appendAdminAuditLog,
    createHostAdmin,
    updateHostStatusAdmin,
    updateHostRateAdmin,
    updateHostPinAdmin,
    recordHostPayoutAdmin,
    banTargetAdmin,
    unbanTargetAdmin,
    reviewReportAdmin,
    countOpenSupportTickets,
    createSupportTicket,
    createSupportTicketAtomic,
    getSupportTicketForRequester,
    listSupportTicketsForRequester,
    listSupportTicketsAdmin,
    updateSupportTicketAdmin,
    getAdminOverviewAdmin,
  };
}

module.exports = { createPostgresStore, sha256Hex, buildPgPoolConfig };
