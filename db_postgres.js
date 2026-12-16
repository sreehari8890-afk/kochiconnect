const crypto = require("crypto");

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

function buildPgPoolConfig(connectionString) {
  const conn = String(connectionString || "").trim();
  if (!conn) {
    throw new Error("DATABASE_URL is required when DB_MODE=postgres");
  }
  const isLocal = /localhost|127\.0\.0\.1/i.test(conn);
  const ssl = !isLocal && process.env.PG_SSL !== "false" ? { rejectUnauthorized: false } : false;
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

  async function upsertCallerLogin({ phone, displayName, sessionToken, signupBonus = 0 }) {
    const tokenHash = sha256Hex(sessionToken);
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
        const uRes = await client.query(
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

  async function verifyCallerSession(phone, rawSessionToken) {
    if (!phone || !rawSessionToken) return null;
    const res = await query(
      `select u.id, u.phone, u.display_name, u.session_token_hash, w.id as wallet_id, w.balance, w.total_spent
       from public.users u
       join public.wallets w on w.user_id = u.id
       where u.phone = $1`,
      [phone]
    );
    const row = res.rows[0];
    if (!row || !row.session_token_hash) return null;
    if (!timingSafeEqualStr(sha256Hex(rawSessionToken), row.session_token_hash)) return null;
    return {
      id: row.id,
      phone: row.phone,
      name: row.display_name,
      walletId: row.wallet_id,
      balance: Number(row.balance || 0),
      totalSpent: Number(row.total_spent || 0),
    };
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

  async function getAdminOverviewAdmin() {
    const [
      revRes,
      hostsRes,
      callersRes,
      paymentsRes,
      payoutsRes,
      callsRes,
      reportsRes,
      pendingCountRes,
      restrRes,
      auditRes,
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
        capturedPaymentsTotal: Number(payments.filter((p) => p.status === "captured").reduce((s, p) => s + p.amount, 0).toFixed(2)),
        pendingPaymentOrders: payments.filter((p) => p.status !== "captured").length,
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
    };
  }

  return {
    sha256Hex,
    timingSafeEqualStr,
    query,
    withTransaction,
    close,
    recoverStaleCallsOnStartup,
    getOrCreateAnonSecret,
    getOtpChallenge,
    upsertOtpChallenge,
    incrementOtpAttempt,
    deleteOtpChallenge,
    upsertCallerLogin,
    verifyCallerSession,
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
    recordHostPayoutAdmin,
    banTargetAdmin,
    unbanTargetAdmin,
    reviewReportAdmin,
    getAdminOverviewAdmin,
  };
}

module.exports = { createPostgresStore, sha256Hex, buildPgPoolConfig };
