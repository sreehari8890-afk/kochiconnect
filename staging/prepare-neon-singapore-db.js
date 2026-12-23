/**
 * KochiConnect — Isolated Singapore Neon Free PostgreSQL Bootstrap & Synthetic Seeder
 *
 * STRICT SAFETY LOCKS:
 * - Refuses to run unless STAGING_ISOLATION_MODE=true.
 * - Refuses any DATABASE_URL referencing Supabase, production (vojxgbcqfyxygmrvizjj),
 *   or Calorie DT (zvzagigjarwkrrwtcdqb).
 * - Requires a Neon Singapore (*.neon.tech) or localhost test database URL.
 * - Seeds ONLY synthetic test hosts and synthetic test callers (never real customer data).
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { Pool } = require("pg");
const { buildPgPoolConfig } = require("../db_postgres");

const FORBIDDEN_PATTERNS = [
  /vojxgbcqfyxygmrvizjj/i,
  /zvzagigjarwkrrwtcdqb/i,
  /umtnkilehgczngkyxhnm/i,
  /supabase\.co/i,
  /pooler\.supabase\.com/i,
];

function assertSafeStagingDatabaseUrl(conn) {
  const url = String(conn || "").trim();
  if (!url) {
    throw new Error("SAFETY_ABORT: DATABASE_URL is required.");
  }
  if (process.env.STAGING_ISOLATION_MODE !== "true") {
    throw new Error("SAFETY_ABORT: Set STAGING_ISOLATION_MODE=true before running the Singapore test DB seeder.");
  }
  for (const pat of FORBIDDEN_PATTERNS) {
    if (pat.test(url)) {
      throw new Error("SAFETY_ABORT: Refusing to connect to any Supabase / production / Calorie DT database.");
    }
  }
  const isAllowedTarget = /\.neon\.tech\b/i.test(url) || /localhost|127\.0\.0\.1/i.test(url);
  if (!isAllowedTarget) {
    throw new Error("SAFETY_ABORT: DATABASE_URL must target a disposable Neon (*.neon.tech) or localhost test database.");
  }
  return url;
}

function hashTestPin(pin) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(String(pin), salt, 32).toString("hex");
  return `${salt}:${hash}`;
}

async function prepareNeonSingaporeTestDb() {
  const dbUrl = assertSafeStagingDatabaseUrl(process.env.DATABASE_URL);
  const pool = new Pool(buildPgPoolConfig(dbUrl));
  const repoDir = path.join(__dirname, "..");

  try {
    // 1. Ensure standard roles exist on Neon Free Postgres for 001/002/003 GRANT/REVOKE parity
    await pool.query(`
      do $$ begin
        if not exists (select 1 from pg_roles where rolname = 'anon') then create role anon nologin; end if;
        if not exists (select 1 from pg_roles where rolname = 'authenticated') then create role authenticated nologin; end if;
        if not exists (select 1 from pg_roles where rolname = 'service_role') then create role service_role nologin bypassrls; end if;
      end $$;
    `);

    // 2. Apply migrations 001, 002, and 003 idempotently
    for (const mig of ["001_initial_schema.sql", "002_atomic_rpcs.sql", "003_security_monitoring.sql"]) {
      const sql = fs.readFileSync(path.join(repoDir, "migrations", mig), "utf8");
      await pool.query(sql);
    }

    // 3. Seed 100% synthetic test hosts (6+ char test PINs) and synthetic callers
    const syntheticHosts = [
      { code: "SG-TEST-ANANYA", name: "Ananya (Test)", gender: "Female", pin: "SgTest!101", upi: "sgtest1@okaxis" },
      { code: "SG-TEST-MEERA", name: "Meera (Test)", gender: "Female", pin: "SgTest!202", upi: "sgtest2@okaxis" },
    ];
    for (const h of syntheticHosts) {
      await pool.query(
        `insert into public.hosts(code, display_name, gender, language, rate_per_min, commission_rate, pin_hash, upi_id, status, is_active)
         values ($1, $2, $3, 'Malayalam / English', 10.00, 0.4000, $4, $5, 'approved', true)
         on conflict (code) do nothing`,
        [h.code, h.name, h.gender, hashTestPin(h.pin), h.upi]
      );
    }

    const syntheticCallers = [
      { phone: "9000011111", name: "TestCaller1", openingInr: 100.0 },
      { phone: "9000022222", name: "TestCaller2", openingInr: 50.0 },
    ];
    for (const c of syntheticCallers) {
      const uRes = await pool.query(
        `insert into public.users(phone, display_name, consent_version, consent_accepted_at)
         values ($1, $2, '2026-12-23', now())
         on conflict (phone) do update set updated_at = now()
         returning id`,
        [c.phone, c.name]
      );
      await pool.query(
        "insert into public.wallets(user_id, balance) values ($1, 0.00) on conflict (user_id) do nothing",
        [uRes.rows[0].id]
      );
      await pool.query(
        "select * from public.credit_wallet_atomic($1, $2, 'migration_opening', $3)",
        [c.phone, c.openingInr, `sg_seed_open_${c.phone}`]
      );
    }

    console.log("SINGAPORE_NEON_TEST_DB_READY:", {
      migrations: ["001_initial_schema.sql", "002_atomic_rpcs.sql", "003_security_monitoring.sql"],
      syntheticHosts: syntheticHosts.map((h) => h.code),
      syntheticCallers: syntheticCallers.map((c) => `******${c.phone.slice(-4)}`),
    });
  } finally {
    await pool.end();
  }
}

if (require.main === module) {
  prepareNeonSingaporeTestDb().catch((err) => {
    console.error(err.message || err);
    process.exit(1);
  });
}

module.exports = { assertSafeStagingDatabaseUrl, prepareNeonSingaporeTestDb };
