const fs = require("fs");
const path = require("path");
const { createPostgresStore } = require("./db_postgres");

function getDbMode() {
  const mode = String(process.env.DB_MODE || "json_legacy").trim().toLowerCase();
  if (mode === "postgres") {
    if (!String(process.env.DATABASE_URL || "").trim()) {
      throw new Error("Configuration error: DB_MODE=postgres requires DATABASE_URL to be set (refusing to fall back to JSON mode).");
    }
    return "postgres";
  }
  return "json_legacy";
}

const DB_PATH = process.env.DB_FILE ? path.resolve(process.env.DB_FILE) : path.join(__dirname, "db.json");
const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_KEY = process.env.SUPABASE_SERVICE_KEY;

const defaultData = {
  adminPin: process.env.ADMIN_PIN || "",
  hosts: {
    "KOCHI-ANANYA": {
      code: "KOCHI-ANANYA",
      displayName: "Ananya",
      gender: "Female",
      language: "Malayalam / English",
      ratePerMin: 10,
      upiId: "",
      totalEarned: 0,
      totalPaid: 0,
      totalMinutes: 0,
    },
    "KOCHI-MEERA": {
      code: "KOCHI-MEERA",
      displayName: "Meera",
      gender: "Female",
      language: "Malayalam / English",
      ratePerMin: 10,
      upiId: "",
      totalEarned: 0,
      totalPaid: 0,
      totalMinutes: 0,
    },
  },
  callers: {},
  calls: [],
  reports: [],
  supportTickets: [],
  payouts: [],
  adminAuditLogs: [],
  blocks: {},
  restrictedIds: {},
  payments: {},
  paymentIds: {},
  webhookEvents: {},
};

let saveQueue = Promise.resolve();

async function initDb() {
  if (getDbMode() === "postgres") {
    return {
      adminPin: process.env.ADMIN_PIN || "",
    };
  }
  if (SUPABASE_URL && SUPABASE_KEY) {
    try {
      const res = await fetch(`${SUPABASE_URL}/rest/v1/kochiconnect_state?id=eq.main&select=data`, {
        headers: {
          apikey: SUPABASE_KEY,
          Authorization: `Bearer ${SUPABASE_KEY}`,
        },
      });
      if (res.ok) {
        const rows = await res.json();
        if (rows.length > 0 && rows[0].data) {
          return {
            ...structuredClone(defaultData),
            ...rows[0].data,
            adminPin: process.env.ADMIN_PIN || "",
          };
        }
        await saveToSupabase(defaultData);
        return structuredClone(defaultData);
      }
    } catch (err) {
      console.error("Supabase init failed, falling back to local db.json:", err.message);
    }
  }
  return loadDb();
}

function loadDb() {
  if (getDbMode() === "postgres") {
    return {
      adminPin: process.env.ADMIN_PIN || "",
    };
  }
  try {
    if (fs.existsSync(DB_PATH)) {
      const raw = fs.readFileSync(DB_PATH, "utf8");
      const parsed = JSON.parse(raw);
      return {
        ...structuredClone(defaultData),
        ...parsed,
        adminPin: process.env.ADMIN_PIN || "",
      };
    }
  } catch (err) {
    console.error("Failed to load db.json, using defaults:", err.message);
  }
  const initial = structuredClone(defaultData);
  fs.writeFileSync(DB_PATH, JSON.stringify(initial, null, 2), "utf8");
  return initial;
}

async function saveToSupabase(data) {
  if (!SUPABASE_URL || !SUPABASE_KEY) return;
  try {
    await fetch(`${SUPABASE_URL}/rest/v1/kochiconnect_state`, {
      method: "POST",
      headers: {
        apikey: SUPABASE_KEY,
        Authorization: `Bearer ${SUPABASE_KEY}`,
        "Content-Type": "application/json",
        Prefer: "resolution=merge-duplicates",
      },
      body: JSON.stringify({ id: "main", data }),
    });
  } catch (err) {
    console.error("Supabase save error:", err.message);
  }
}

function saveDb(data) {
  try {
    fs.writeFileSync(DB_PATH, JSON.stringify(data, null, 2), "utf8");
  } catch {}
  if (SUPABASE_URL && SUPABASE_KEY) {
    const snapshot = structuredClone(data);
    saveQueue = saveQueue.then(() => saveToSupabase(snapshot));
  }
}

module.exports = { initDb, loadDb, saveDb, getDbMode, createPostgresStore };
