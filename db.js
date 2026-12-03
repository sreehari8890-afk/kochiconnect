const fs = require("fs");
const path = require("path");

const DB_PATH = path.join(__dirname, "db.json");

const defaultData = {
  adminPin: process.env.ADMIN_PIN || "1234",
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
  callers: {}, // nameLower -> { name, balance, totalSpent }
  calls: [], // { id, callerName, hostName, hostCode, durationSec, totalCharged, hostEarned, endedAt }
  reports: [], // { id, reporterName, reportedName, callId, reason, createdAt }
};

function loadDb() {
  try {
    if (fs.existsSync(DB_PATH)) {
      const raw = fs.readFileSync(DB_PATH, "utf8");
      return { ...defaultData, ...JSON.parse(raw) };
    }
  } catch (err) {
    console.error("Failed to load db.json, using defaults:", err.message);
  }
  saveDb(defaultData);
  return structuredClone(defaultData);
}

function saveDb(data) {
  fs.writeFileSync(DB_PATH, JSON.stringify(data, null, 2), "utf8");
}

module.exports = { loadDb, saveDb };
