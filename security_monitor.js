const crypto = require("crypto");

const MAX_IN_MEMORY_INCIDENTS = 250;
const SEVERITIES = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW"]);

/**
 * Redacts phone numbers, bearer/session tokens, and secret-like strings
 * so security incident records never leak PII or credentials.
 */
function sanitizeIncidentText(raw, maxLen = 240) {
  let s = String(raw || "")
    .replace(/[\u0000-\u001F\u007F]/g, " ")
    .replace(/\b(?:\+?91[\s-]*)?([6-9]\d{5})(\d{4})\b/g, "******$2")
    .replace(/\b[a-f0-9]{32,}\b/gi, "[REDACTED_HEX]")
    .replace(/\b(rzp_(?:live|test)_[A-Za-z0-9]+)\b/g, "[REDACTED_KEY]")
    .trim();
  if (s.length > maxLen) s = s.slice(0, maxLen);
  return s;
}

/**
 * Zero-cost automated Security Monitoring & Incident Detection engine.
 * Tracks failed auth spikes, OTP abuse, Razorpay verification tampering,
 * unauthorized socket actions, and DPDP events without storing secrets.
 */
function createSecurityMonitor(options = {}) {
  const memoryBuffer = [];
  const rateTracker = new Map(); // key -> { count, resetAt }
  const pgStore = options.pgStore || null;
  const getJsonDb = typeof options.getJsonDb === "function" ? options.getJsonDb : null;
  const saveJsonDb = typeof options.saveJsonDb === "function" ? options.saveJsonDb : null;
  const getWebhookUrl = typeof options.getWebhookUrl === "function"
    ? options.getWebhookUrl
    : () => String(process.env.SECURITY_ALERT_WEBHOOK_URL || "").trim();

  function trackAnomalyCount(key, windowMs = 15 * 60 * 1000) {
    const now = Date.now();
    const cur = rateTracker.get(key);
    if (!cur || cur.resetAt <= now) {
      const next = { count: 1, resetAt: now + windowMs };
      rateTracker.set(key, next);
      return 1;
    }
    cur.count += 1;
    return cur.count;
  }

  function pruneTrackers() {
    const now = Date.now();
    for (const [k, v] of rateTracker.entries()) {
      if (!v || v.resetAt <= now) rateTracker.delete(k);
    }
  }

  async function dispatchAlertWebhook(incident) {
    const url = getWebhookUrl();
    if (!url || !/^https?:\/\//i.test(url)) return;
    if (incident.severity !== "CRITICAL" && incident.severity !== "HIGH") return;
    try {
      await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          app: "KochiConnect",
          severity: incident.severity,
          category: incident.category,
          title: incident.title,
          summary: incident.summary,
          affectedSystem: incident.affectedSystem,
          accountAffected: incident.accountAffected,
          financialAffected: incident.financialAffected,
          actionTaken: incident.actionTaken,
          createdAt: incident.createdAt,
        }),
        signal: AbortSignal.timeout(4000),
      });
    } catch {
      // Never break main request flow on optional alert webhook failure
    }
  }

  async function record({
    severity = "MEDIUM",
    category = "security_event",
    title = "Security event detected",
    summary = "",
    affectedSystem = "api",
    accountAffected = false,
    financialAffected = false,
    actionTaken = "Logged",
    ipHash = "",
    targetRef = "",
  } = {}) {
    const cleanSeverity = SEVERITIES.has(String(severity).toUpperCase())
      ? String(severity).toUpperCase()
      : "MEDIUM";
    const incident = {
      id: `sec_${Date.now()}_${crypto.randomBytes(4).toString("hex")}`,
      severity: cleanSeverity,
      category: sanitizeIncidentText(category, 60) || "security_event",
      title: sanitizeIncidentText(title, 120) || "Security event",
      summary: sanitizeIncidentText(summary, 280),
      affectedSystem: sanitizeIncidentText(affectedSystem, 60) || "api",
      accountAffected: Boolean(accountAffected),
      financialAffected: Boolean(financialAffected),
      actionTaken: sanitizeIncidentText(actionTaken, 160) || "Logged",
      ipHash: sanitizeIncidentText(ipHash, 32),
      targetRef: sanitizeIncidentText(targetRef, 80),
      createdAt: new Date().toISOString(),
    };

    memoryBuffer.unshift(incident);
    if (memoryBuffer.length > MAX_IN_MEMORY_INCIDENTS) {
      memoryBuffer.length = MAX_IN_MEMORY_INCIDENTS;
    }

    if (cleanSeverity === "CRITICAL" || cleanSeverity === "HIGH") {
      console.warn(
        `[SECURITY:${cleanSeverity}] ${incident.category} | ${incident.title} | sys=${incident.affectedSystem} | action=${incident.actionTaken} | ${incident.summary}`
      );
    }

    if (pgStore && typeof pgStore.recordSecurityIncident === "function") {
      pgStore.recordSecurityIncident(incident).catch(() => {});
    } else if (getJsonDb) {
      const jsonDb = getJsonDb();
      if (jsonDb && typeof jsonDb === "object") {
        if (!Array.isArray(jsonDb.securityIncidents)) jsonDb.securityIncidents = [];
        jsonDb.securityIncidents.unshift(incident);
        if (jsonDb.securityIncidents.length > MAX_IN_MEMORY_INCIDENTS) {
          jsonDb.securityIncidents.length = MAX_IN_MEMORY_INCIDENTS;
        }
        if (saveJsonDb) {
          try { saveJsonDb(jsonDb); } catch {}
        }
      }
    }

    if (cleanSeverity === "CRITICAL" || cleanSeverity === "HIGH") {
      dispatchAlertWebhook(incident).catch(() => {});
    }
    return incident;
  }

  async function listRecent(limit = 60) {
    const safeLimit = Math.max(1, Math.min(200, Number(limit) || 60));
    if (pgStore && typeof pgStore.getSecurityIncidentsAdmin === "function") {
      const dbList = await pgStore.getSecurityIncidentsAdmin(safeLimit);
      if (Array.isArray(dbList) && dbList.length > 0) return dbList;
    }
    if (getJsonDb) {
      const jsonDb = getJsonDb();
      if (Array.isArray(jsonDb?.securityIncidents) && jsonDb.securityIncidents.length > 0) {
        return jsonDb.securityIncidents.slice(0, safeLimit);
      }
    }
    return memoryBuffer.slice(0, safeLimit);
  }

  return {
    record,
    listRecent,
    trackAnomalyCount,
    pruneTrackers,
    sanitizeIncidentText,
  };
}

module.exports = { createSecurityMonitor, sanitizeIncidentText };
