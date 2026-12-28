let adminSessionToken = "";
let lastData = null;
function adminAuthHeaders(json = false) {
  const h = adminSessionToken ? { "Authorization": `Bearer ${adminSessionToken}` } : {};
  if (json) h["Content-Type"] = "application/json";
  return h;
}
const PAGE_SIZE = 10;
const pageState = { hosts: 1, callers: 1, payments: 1, payouts: 1, calls: 1, reports: 1 };

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function showBanner(msg, isError = false) {
  const el = document.getElementById("dashBanner");
  if (!el) return;
  el.textContent = msg;
  el.classList.toggle("err", Boolean(isError));
  el.classList.remove("hidden");
  clearTimeout(showBanner._t);
  showBanner._t = setTimeout(() => el.classList.add("hidden"), 4500);
}

function paginate(items, key) {
  const totalPages = Math.max(1, Math.ceil(items.length / PAGE_SIZE));
  if (pageState[key] > totalPages) pageState[key] = totalPages;
  if (pageState[key] < 1) pageState[key] = 1;
  const start = (pageState[key] - 1) * PAGE_SIZE;
  return { slice: items.slice(start, start + PAGE_SIZE), page: pageState[key], totalPages, total: items.length };
}

function renderPager(elId, pageInfo, key, renderFn) {
  const el = document.getElementById(elId);
  if (!el) return;
  el.innerHTML = "";
  if (pageInfo.total <= PAGE_SIZE) {
    if (pageInfo.total > 0) el.textContent = `Showing ${pageInfo.total} of ${pageInfo.total}`;
    return;
  }
  const prev = document.createElement("button");
  prev.className = "btn btn-muted";
  prev.textContent = "Prev";
  prev.disabled = pageInfo.page <= 1;
  prev.addEventListener("click", () => { pageState[key]--; renderFn(); });

  const label = document.createElement("span");
  label.textContent = `Page ${pageInfo.page} of ${pageInfo.totalPages} (${pageInfo.total} items)`;

  const next = document.createElement("button");
  next.className = "btn btn-muted";
  next.textContent = "Next";
  next.disabled = pageInfo.page >= pageInfo.totalPages;
  next.addEventListener("click", () => { pageState[key]++; renderFn(); });

  el.appendChild(prev);
  el.appendChild(label);
  el.appendChild(next);
}

async function loadOverview() {
  const res = await fetch("/api/admin/overview", { headers: adminAuthHeaders(false) });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    if (res.status === 401 && adminSessionToken) {
      adminSessionToken = "";
      document.getElementById("dashBox").classList.add("hidden");
      document.getElementById("adminRefreshBtn").classList.add("hidden");
      document.getElementById("adminLogoutBtn").classList.add("hidden");
      document.getElementById("loginBox").classList.remove("hidden");
    }
    return { ok: false, error: err.error || "Invalid or expired Admin session." };
  }
  lastData = await res.json();
  document.getElementById("loginBox").classList.add("hidden");
  document.getElementById("dashBox").classList.remove("hidden");
  document.getElementById("adminRefreshBtn").classList.remove("hidden");
  document.getElementById("adminLogoutBtn").classList.remove("hidden");

  document.getElementById("totalRev").textContent = `₹${Number(lastData.totalRevenue || 0).toFixed(2)}`;
  document.getElementById("platformProfit").textContent = `₹${Number(lastData.platformProfit || 0).toFixed(2)}`;
  document.getElementById("hostShare").textContent = `₹${Number(lastData.totalHostShare || 0).toFixed(2)}`;

  const st = lastData.stats || {};
  document.getElementById("statWalletLiability").textContent = `₹${Number(st.totalWalletLiability || 0).toFixed(2)}`;
  document.getElementById("statUnpaidPayouts").textContent = `₹${Number(st.totalUnpaidPayouts || 0).toFixed(2)}`;
  document.getElementById("statCapturedPay").textContent = `₹${Number(st.capturedPaymentsTotal || 0).toFixed(2)}`;
  document.getElementById("statCounts").textContent = `${st.totalCallers || 0} / ${st.totalHosts || 0}`;
  document.getElementById("statPendingReports").textContent = String(st.pendingReports || 0);
  const mismatchEl = document.getElementById("statWalletMismatches");
  if (mismatchEl) {
    const mm = Number(st.walletMismatches || 0);
    mismatchEl.textContent = String(mm);
    mismatchEl.style.color = mm > 0 ? "#b91c1c" : "";
  }
  const secEl = document.getElementById("statSecurityAlerts");
  if (secEl) {
    const highCount = (lastData.securityIncidents || []).filter((i) => i.severity === "HIGH" || i.severity === "CRITICAL").length;
    secEl.textContent = String(highCount);
  }

  renderHosts();
  renderCallers();
  renderPayments();
  renderPayouts();
  renderCalls();
  renderReports();
  renderRestrictions();
  renderAuditLogs();
  renderSecurityIncidents();
  await loadSupportTicketsAdmin();
  return { ok: true };
}

function renderHosts() {
  if (!lastData) return;
  const q = (document.getElementById("hostSearch").value || "").trim().toLowerCase();
  const flt = document.getElementById("hostFilter").value;
  const filtered = (lastData.hosts || []).filter((h) => {
    const matchQ = !q || String(h.displayName).toLowerCase().includes(q) || String(h.code).toLowerCase().includes(q) || String(h.upiId || "").toLowerCase().includes(q);
    if (!matchQ) return false;
    if (flt === "unpaid") return Number(h.unpaid || 0) > 0;
    if (flt !== "all") return (h.status || "approved") === flt;
    return true;
  });
  const pg = paginate(filtered, "hosts");
  const tbody = document.getElementById("hostsTable");
  tbody.innerHTML = "";
  if (!pg.slice.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">No matching hosts found.</td></tr>`;
  } else {
    pg.slice.forEach((h) => {
      const unpaid = Math.max(0, Number(h.unpaid ?? (h.totalEarned - h.totalPaid)));
      const status = h.status || "approved";
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td><strong>${escapeHtml(h.displayName)}</strong><div class="muted" style="font-size:0.75rem;">${escapeHtml(h.gender || "")} • ${escapeHtml(h.language || "")}</div></td>
        <td><code>${escapeHtml(h.code)}</code></td>
        <td><span class="badge-src ${escapeHtml(status)}">${escapeHtml(status)}</span>${h.statusReason ? `<div class="muted" style="font-size:0.74rem;margin-top:3px;">${escapeHtml(h.statusReason)}</div>` : ""}</td>
        <td>₹${Number(h.ratePerMin)}/min</td>
        <td>${h.upiId ? escapeHtml(h.upiId) : "<span class='muted'>Not added yet</span>"}</td>
        <td><strong>₹${unpaid.toFixed(2)}</strong><div class="muted" style="font-size:0.74rem;">Paid: ₹${Number(h.totalPaid || 0).toFixed(2)}</div></td>
      `;
      const tdAct = document.createElement("td");
      tdAct.className = "act-cell";

      const rateBtn = document.createElement("button");
      rateBtn.className = "btn btn-muted";
      rateBtn.textContent = "Edit Rate";
      rateBtn.addEventListener("click", () => updateHostRate(h.code, h.ratePerMin));
      tdAct.appendChild(rateBtn);

      const resetPinBtn = document.createElement("button");
      resetPinBtn.className = "btn btn-muted";
      resetPinBtn.textContent = "Reset PIN";
      resetPinBtn.addEventListener("click", () => resetHostPin(h.code));
      tdAct.appendChild(resetPinBtn);

      if (status !== "approved") {
        const appBtn = document.createElement("button");
        appBtn.className = "btn btn-green";
        appBtn.textContent = status === "pending" ? "Approve" : "Reactivate";
        appBtn.addEventListener("click", () => updateHostStatus(h.code, "approved"));
        tdAct.appendChild(appBtn);
      }
      if (status === "pending") {
        const rejBtn = document.createElement("button");
        rejBtn.className = "btn btn-red";
        rejBtn.textContent = "Reject";
        rejBtn.addEventListener("click", () => updateHostStatus(h.code, "rejected"));
        tdAct.appendChild(rejBtn);
      } else if (status === "approved") {
        const susBtn = document.createElement("button");
        susBtn.className = "btn btn-red";
        susBtn.textContent = "Suspend";
        susBtn.addEventListener("click", () => updateHostStatus(h.code, "suspended"));
        tdAct.appendChild(susBtn);
      }

      if (unpaid > 0) {
        const payBtn = document.createElement("button");
        payBtn.className = "btn btn-green";
        payBtn.textContent = "Mark Paid";
        payBtn.addEventListener("click", () => markPaid(h.code, h.upiId, unpaid));
        tdAct.appendChild(payBtn);
      }

      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
  }
  renderPager("hostsPager", pg, "hosts", renderHosts);
}

function renderCallers() {
  if (!lastData) return;
  const q = (document.getElementById("callerSearch").value || "").trim().toLowerCase();
  const flt = document.getElementById("callerFilter").value;
  const filtered = (lastData.callers || []).filter((c) => {
    const matchQ = !q || String(c.name).toLowerCase().includes(q) || String(c.phoneMasked).toLowerCase().includes(q) || String(c.id).toLowerCase().includes(q);
    if (!matchQ) return false;
    if (flt === "balance") return Number(c.balance || 0) > 0;
    if (flt === "restricted") return Boolean(c.isRestricted);
    return true;
  });
  const pg = paginate(filtered, "callers");
  const tbody = document.getElementById("callersTable");
  tbody.innerHTML = "";
  if (!pg.slice.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="muted">No callers recorded yet.</td></tr>`;
  } else {
    pg.slice.forEach((c) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td><strong>${escapeHtml(c.name)}</strong></td>
        <td><code>${escapeHtml(c.phoneMasked)}</code></td>
        <td><strong>₹${Number(c.balance || 0).toFixed(2)}</strong></td>
        <td>₹${Number(c.totalSpent || 0).toFixed(2)}</td>
        <td>${c.isRestricted ? `<span class="badge-banned">Restricted until ${escapeHtml(new Date(c.restrictedUntil).toLocaleString())}</span>` : "<span class='muted'>Active</span>"}</td>
      `;
      const tdAct = document.createElement("td");
      const btn = document.createElement("button");
      if (c.isRestricted) {
        btn.className = "btn btn-muted";
        btn.textContent = "Unban";
        btn.addEventListener("click", () => unbanTarget(c.id));
      } else {
        btn.className = "btn btn-red";
        btn.textContent = "Ban 24h";
        btn.addEventListener("click", () => banTarget(c.id, "Caller suspended by Admin", ""));
      }
      tdAct.appendChild(btn);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
  }
  renderPager("callersPager", pg, "callers", renderCallers);
}

function renderPayments() {
  if (!lastData) return;
  const q = (document.getElementById("paymentSearch").value || "").trim().toLowerCase();
  const flt = document.getElementById("paymentFilter").value;
  const filtered = (lastData.payments || []).filter((p) => {
    const matchQ = !q || String(p.orderId).toLowerCase().includes(q) || String(p.paymentId || "").toLowerCase().includes(q) || String(p.phoneMasked).toLowerCase().includes(q);
    if (!matchQ) return false;
    if (flt !== "all") return p.status === flt;
    return true;
  });
  const pg = paginate(filtered, "payments");
  const tbody = document.getElementById("paymentsTable");
  tbody.innerHTML = pg.slice.length
    ? pg.slice.map((p) => `
        <tr>
          <td><code>${escapeHtml(p.orderId)}</code></td>
          <td>${escapeHtml(p.phoneMasked)}</td>
          <td><strong>₹${Number(p.amount).toFixed(2)}</strong></td>
          <td><span class="badge-src ${escapeHtml(p.status)}">${escapeHtml(p.status)}</span></td>
          <td class="muted">${p.paymentId ? escapeHtml(p.paymentId) : "—"}</td>
          <td class="muted">${p.createdAt ? escapeHtml(new Date(p.createdAt).toLocaleString()) : "—"}</td>
        </tr>`).join("")
    : `<tr><td colspan="6" class="muted">No payment orders recorded yet.</td></tr>`;
  renderPager("paymentsPager", pg, "payments", renderPayments);
}

function renderPayouts() {
  if (!lastData) return;
  const pg = paginate(lastData.payouts || [], "payouts");
  const tbody = document.getElementById("payoutsTable");
  tbody.innerHTML = pg.slice.length
    ? pg.slice.map((p) => `
        <tr>
          <td><strong>${escapeHtml(p.hostName)}</strong><div class="muted" style="font-size:0.75rem;">${escapeHtml(p.hostCode)}</div></td>
          <td><code>${escapeHtml(p.upiId)}</code></td>
          <td style="color:#6ee7b7;"><strong>₹${Number(p.amount).toFixed(2)}</strong></td>
          <td class="muted">${escapeHtml(p.note || "")}</td>
          <td class="muted">${escapeHtml(p.settledBy || "admin")}</td>
          <td class="muted">${escapeHtml(new Date(p.settledAt).toLocaleString())}</td>
        </tr>`).join("")
    : `<tr><td colspan="6" class="muted">No host payouts recorded yet.</td></tr>`;
  renderPager("payoutsPager", pg, "payouts", renderPayouts);
}

function renderCalls() {
  if (!lastData) return;
  const q = (document.getElementById("callSearch").value || "").trim().toLowerCase();
  const filtered = (lastData.calls || []).filter((c) => {
    if (!q) return true;
    return String(c.callerName || "").toLowerCase().includes(q)
      || String(c.hostName || "").toLowerCase().includes(q)
      || String(c.status || "").toLowerCase().includes(q);
  });
  const pg = paginate(filtered, "calls");
  const cbody = document.getElementById("callsTable");
  cbody.innerHTML = pg.slice.length
    ? pg.slice.map((c) => `
        <tr>
          <td>${escapeHtml(c.callerName)}</td>
          <td>${escapeHtml(c.hostName)}</td>
          <td>${Math.floor(Number(c.durationSec || 0) / 60)}m ${Number(c.durationSec || 0) % 60}s</td>
          <td>₹${Number(c.totalCharged || 0).toFixed(2)}</td>
          <td style="color:#f4b29c;">₹${Number(c.hostEarned || 0).toFixed(2)}</td>
          <td class="muted">${c.endedAt ? escapeHtml(new Date(c.endedAt).toLocaleString()) : "Active"}</td>
        </tr>`).join("")
    : `<tr><td colspan="6" class="muted">No matching calls recorded yet.</td></tr>`;
  renderPager("callsPager", pg, "calls", renderCalls);
}

function renderReports() {
  if (!lastData) return;
  const q = (document.getElementById("reportSearch").value || "").trim().toLowerCase();
  const srcFlt = document.getElementById("reportSourceFilter").value;
  const stFlt = document.getElementById("reportStatusFilter").value;
  const filtered = (lastData.reports || []).filter((r) => {
    if (srcFlt !== "all" && (r.source || "voice_call") !== srcFlt) return false;
    if (stFlt !== "all" && (r.status || "pending") !== stFlt) return false;
    if (!q) return true;
    return String(r.reporterName || "").toLowerCase().includes(q)
      || String(r.reportedName || "").toLowerCase().includes(q)
      || String(r.reportedId || "").toLowerCase().includes(q)
      || String(r.reason || "").toLowerCase().includes(q);
  });
  const pg = paginate(filtered, "reports");
  const rbody = document.getElementById("reportsTable");
  rbody.innerHTML = "";
  if (!pg.slice.length) {
    rbody.innerHTML = `<tr><td colspan="7" class="muted">No matching safety reports.</td></tr>`;
  } else {
    const reviewLabels = {
      pending: "Pending review",
      reviewed: "Reviewed",
      dismissed: "Dismissed",
      action_taken: "Action taken",
    };
    pg.slice.forEach((r) => {
      const tr = document.createElement("tr");
      const isStranger = r.source === "stranger_chat";
      const srcClass = isStranger ? "stranger" : "call";
      const revLabel = reviewLabels[r.status || "pending"] || "Pending review";
      const noteLine = r.reviewNote ? `<div class="muted" style="font-size:0.74rem;margin-top:2px;">Note: ${escapeHtml(r.reviewNote)}</div>` : "";
      const statusHtml = r.isRestricted
        ? `<div class="badge-banned">Banned until ${escapeHtml(new Date(r.restrictedUntil).toLocaleString())}</div><div class="muted" style="font-size:0.76rem;">${escapeHtml(r.restrictionReason || r.reason)}</div><div class="muted" style="font-size:0.72rem;margin-top:2px;">Status: ${escapeHtml(revLabel)}</div>${noteLine}`
        : `<span class="muted">Not restricted (${escapeHtml(revLabel)})</span>${noteLine}`;

      const actionTd = document.createElement("td");
      actionTd.className = "act-cell";
      if (!r.status || r.status === "pending") {
        const revBtn = document.createElement("button");
        revBtn.className = "btn btn-muted";
        revBtn.textContent = "Review";
        revBtn.addEventListener("click", () => reviewReport(r.id, "reviewed"));
        actionTd.appendChild(revBtn);
      }
      if (r.reportedId && !String(r.reportedId).startsWith("stranger_sock:")) {
        if (r.isRestricted) {
          const unbanBtn = document.createElement("button");
          unbanBtn.className = "btn btn-muted";
          unbanBtn.textContent = "Unban";
          unbanBtn.addEventListener("click", () => unbanTarget(r.reportedId));
          actionTd.appendChild(unbanBtn);
        } else {
          const banBtn = document.createElement("button");
          banBtn.className = "btn btn-red";
          banBtn.textContent = "Ban 24h";
          banBtn.addEventListener("click", () => banTarget(r.reportedId, r.reason, r.reportedIpKey));
          actionTd.appendChild(banBtn);
        }
      } else {
        const unavail = document.createElement("span");
        unavail.className = "muted";
        unavail.textContent = "ID unavailable";
        actionTd.appendChild(unavail);
      }

      tr.innerHTML = `
        <td><span class="badge-src ${srcClass}">${escapeHtml(r.sourceLabel || (isStranger ? "Stranger Chat" : "Voice Call"))}</span></td>
        <td>${escapeHtml(r.reporterName)}</td>
        <td><strong>${escapeHtml(r.reportedName)}</strong><div class="muted" style="font-size:0.75rem;">${escapeHtml(r.reportedId || "")}</div></td>
        <td>${escapeHtml(r.reason)}</td>
        <td>${statusHtml}</td>
        <td class="muted">${escapeHtml(new Date(r.createdAt).toLocaleString())}</td>
      `;
      tr.appendChild(actionTd);
      rbody.appendChild(tr);
    });
  }
  renderPager("reportsPager", pg, "reports", renderReports);
}

function renderRestrictions() {
  if (!lastData) return;
  document.getElementById("restrictedCount").textContent = String(lastData.restrictedCount || 0);
  const resBody = document.getElementById("restrictionsTable");
  resBody.innerHTML = "";
  if (!lastData.restrictions || !lastData.restrictions.length) {
    resBody.innerHTML = `<tr><td colspan="5" class="muted">No active restrictions.</td></tr>`;
  } else {
    lastData.restrictions.forEach((rec) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td><code>${escapeHtml(rec.id)}</code></td>
        <td>${escapeHtml(rec.reason)}</td>
        <td class="muted">${escapeHtml(rec.restrictedBy)}</td>
        <td>${escapeHtml(new Date(rec.restrictedUntil).toLocaleString())}</td>
      `;
      const tdAct = document.createElement("td");
      const btn = document.createElement("button");
      btn.className = "btn btn-muted";
      btn.textContent = "Unban";
      btn.addEventListener("click", () => unbanTarget(rec.id));
      tdAct.appendChild(btn);
      tr.appendChild(tdAct);
      resBody.appendChild(tr);
    });
  }
}

function renderAuditLogs() {
  if (!lastData) return;
  const body = document.getElementById("auditTable");
  const logs = lastData.auditLogs || [];
  body.innerHTML = logs.length
    ? logs.slice(0, 20).map((l) => {
        const ts = l.createdAt || l.created_at;
        const d = ts ? new Date(ts) : null;
        const timeLabel = d && !Number.isNaN(d.getTime()) ? d.toLocaleString() : "—";
        return `
        <tr>
          <td><code>${escapeHtml(l.action)}</code></td>
          <td>${escapeHtml(l.target || "—")}</td>
          <td class="muted">${escapeHtml(l.details || "")}</td>
          <td class="muted">${escapeHtml(timeLabel)}</td>
        </tr>`;
      }).join("")
    : `<tr><td colspan="4" class="muted">No admin actions recorded yet.</td></tr>`;
}

function renderSecurityIncidents() {
  const tbody = document.getElementById("securityTable");
  if (!tbody) return;
  const items = lastData?.securityIncidents || [];
  tbody.innerHTML = items.length
    ? items.map((inc) => {
        const ts = inc.createdAt || inc.timestamp;
        const d = ts ? new Date(ts) : null;
        const timeLabel = d && !Number.isNaN(d.getTime()) ? d.toLocaleString() : "—";
        return `
        <tr>
          <td><span class="badge-src ${escapeHtml((inc.severity || "LOW").toLowerCase())}">${escapeHtml(inc.severity || "LOW")}</span></td>
          <td><code>${escapeHtml(inc.category || inc.type || "event")}</code></td>
          <td>${escapeHtml(inc.affectedSystem || inc.system || "server")}</td>
          <td>${escapeHtml(inc.title || inc.summary || "")}${inc.summary && inc.title ? ` — ${escapeHtml(inc.summary)}` : ""}</td>
          <td class="muted">${escapeHtml(inc.actionTaken || "Logged")}</td>
          <td class="muted">${escapeHtml(timeLabel)}</td>
        </tr>`;
      }).join("")
    : `<tr><td colspan="6" class="muted">No security incidents recorded in this window.</td></tr>`;
}

async function updateHostStatus(code, status) {
  const reason = status === "approved" ? "" : prompt(`Optional reason for marking ${code} as ${status}:`, "");
  if (reason === null) return;
  const res = await fetch(`/api/admin/hosts/${encodeURIComponent(code)}/status`, {
    method: "POST",
    headers: adminAuthHeaders(true),
    body: JSON.stringify({ status, reason }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    showBanner(err.error || "Could not update host status.", true);
    return;
  }
  showBanner(`Host ${code} marked as ${status}.`);
  loadOverview();
}

async function updateHostRate(code, currentRate) {
  const val = prompt(`Enter new ₹/min rate for ${code} (₹5 - ₹500):`, String(currentRate || 10));
  if (val === null) return;
  const res = await fetch(`/api/admin/hosts/${encodeURIComponent(code)}/rate`, {
    method: "POST",
    headers: adminAuthHeaders(true),
    body: JSON.stringify({ ratePerMin: Number(val) }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    showBanner(err.error || "Could not update host rate.", true);
    return;
  }
  showBanner(`Updated rate for ${code} to ₹${Number(val).toFixed(2)}/min.`);
  loadOverview();
}

async function resetHostPin(code) {
  const newPin = prompt(`Enter new Host PIN for ${code} (min 6 characters, avoid trivial PINs):`, "");
  if (newPin === null) return;
  const trimmed = String(newPin).trim();
  if (trimmed.length < 6) {
    showBanner("Host PIN must be at least 6 characters.", true);
    return;
  }
  const res = await fetch(`/api/admin/hosts/${encodeURIComponent(code)}/reset-pin`, {
    method: "POST",
    headers: adminAuthHeaders(true),
    body: JSON.stringify({ hostPin: trimmed }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    showBanner(err.error || "Could not reset Host PIN.", true);
    return;
  }
  showBanner(`Host PIN reset for ${code}. Share the new PIN privately with the host.`);
  loadOverview();
}

async function reviewReport(reportId, defaultStatus) {
  const errEl = document.getElementById("modActionErr");
  errEl.textContent = "";
  const note = prompt("Optional review note (leave blank or enter summary; Cancel to abort):", "");
  if (note === null) return;
  const statusChoice = confirm("Mark as Reviewed? (Click OK = Reviewed, Cancel = Dismissed)") ? (defaultStatus || "reviewed") : "dismissed";
  const res = await fetch("/api/admin/moderation/review", {
    method: "POST",
    headers: adminAuthHeaders(true),
    body: JSON.stringify({ reportId, status: statusChoice, reviewNote: note }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    errEl.textContent = err.error || "Could not update report status.";
    return;
  }
  showBanner(`Report marked as ${statusChoice}.`);
  loadOverview();
}

async function banTarget(targetId, defaultReason, reportIpTarget) {
  const errEl = document.getElementById("modActionErr");
  errEl.textContent = "";
  const note = prompt(`Enter restriction reason for ${targetId}:`, defaultReason || "Abusive behavior");
  if (note === null) return;
  const hrsStr = prompt("Restriction duration in hours (1 - 8760):", "24");
  if (hrsStr === null) return;
  const alsoBanNetwork = reportIpTarget ? confirm("Also block this network IP hash (stops incognito bypass)? Cancel = ID only.") : false;
  const res = await fetch("/api/admin/moderation/ban", {
    method: "POST",
    headers: adminAuthHeaders(true),
    body: JSON.stringify({
      targetId,
      reason: note || defaultReason,
      durationHours: Number(hrsStr) || 24,
      alsoBanNetwork,
      reportIpTarget: alsoBanNetwork ? reportIpTarget : "",
    }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    errEl.textContent = err.error || "Could not apply restriction.";
    return;
  }
  showBanner(`Restriction applied to ${targetId}.`);
  loadOverview();
}

async function unbanTarget(targetId) {
  const errEl = document.getElementById("modActionErr");
  errEl.textContent = "";
  if (!confirm(`Remove active restriction for ${targetId}?`)) return;
  const res = await fetch("/api/admin/moderation/unban", {
    method: "POST",
    headers: adminAuthHeaders(true),
    body: JSON.stringify({ targetId }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    errEl.textContent = err.error || "Could not remove restriction.";
    return;
  }
  showBanner(`Restriction removed for ${targetId}.`);
  loadOverview();
}

async function markPaid(code, upiId, unpaid) {
  if (!upiId) {
    showBanner(`Cannot mark paid: ${code} has not saved a UPI ID yet.`, true);
    return;
  }
  const utrInput = prompt(
    `Record manual UPI settlement of ₹${Number(unpaid).toFixed(2)} to ${upiId} for ${code}.\n\nOptional: Enter UPI UTR / Bank Reference (or leave blank and click OK):`,
    ""
  );
  if (utrInput === null) return;
  const externalRef = String(utrInput || "").trim().slice(0, 64);
  const note = externalRef
    ? `Manual UPI settlement (UTR: ${externalRef})`
    : "Manual UPI settlement from Admin Dashboard";
  const res = await fetch(`/api/admin/hosts/${encodeURIComponent(code)}/pay`, {
    method: "POST",
    headers: adminAuthHeaders(true),
    body: JSON.stringify({ note, externalRef: externalRef || undefined }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    showBanner(err.error || "Payout recording failed.", true);
    return;
  }
  showBanner(`Recorded ₹${Number(unpaid).toFixed(2)} payout to ${code} (${upiId})${externalRef ? ` • UTR: ${externalRef}` : ""}.`);
  loadOverview();
}

document.getElementById("adminLoginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  document.getElementById("loginErr").textContent = "";
  const pin = document.getElementById("pinInput").value.trim();
  const loginRes = await fetch("/api/admin/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ pin }),
  });
  const loginData = await loginRes.json().catch(() => ({}));
  if (!loginRes.ok || !loginData.adminToken) {
    document.getElementById("loginErr").textContent = loginData.error || "Invalid Admin PIN.";
    return;
  }
  adminSessionToken = loginData.adminToken;
  const result = await loadOverview();
  if (!result.ok) document.getElementById("loginErr").textContent = result.error;
});

document.getElementById("adminRefreshBtn").addEventListener("click", () => {
  loadOverview();
  showBanner("Dashboard refreshed.");
});

document.getElementById("adminLogoutBtn").addEventListener("click", async () => {
  if (adminSessionToken) {
    await fetch("/api/admin/logout", {
      method: "POST",
      headers: adminAuthHeaders(false),
    }).catch(() => {});
  }
  adminSessionToken = "";
  lastData = null;
  document.getElementById("pinInput").value = "";
  document.getElementById("dashBox").classList.add("hidden");
  document.getElementById("adminRefreshBtn").classList.add("hidden");
  document.getElementById("adminLogoutBtn").classList.add("hidden");
  document.getElementById("loginBox").classList.remove("hidden");
});

document.getElementById("addHostForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = document.getElementById("hostFormErr");
  errEl.textContent = "";
  const res = await fetch("/api/admin/hosts", {
    method: "POST",
    headers: adminAuthHeaders(true),
    body: JSON.stringify({
      code: document.getElementById("newCode").value,
      displayName: document.getElementById("newName").value,
      gender: document.getElementById("newGender").value,
      ratePerMin: document.getElementById("newRate").value,
      hostPin: document.getElementById("newHostPin").value,
      status: document.getElementById("newHostStatus").value,
    }),
  });
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    errEl.textContent = data.error || "Could not create host.";
    return;
  }
  e.target.reset();
  showBanner("Host created successfully.");
  loadOverview();
});

["hostSearch", "hostFilter"].forEach((id) => {
  document.getElementById(id).addEventListener("input", () => { pageState.hosts = 1; renderHosts(); });
});
["callerSearch", "callerFilter"].forEach((id) => {
  document.getElementById(id).addEventListener("input", () => { pageState.callers = 1; renderCallers(); });
});
["paymentSearch", "paymentFilter"].forEach((id) => {
  document.getElementById(id).addEventListener("input", () => { pageState.payments = 1; renderPayments(); });
});
document.getElementById("callSearch").addEventListener("input", () => { pageState.calls = 1; renderCalls(); });
["reportSearch", "reportSourceFilter", "reportStatusFilter"].forEach((id) => {
  document.getElementById(id).addEventListener("input", () => { pageState.reports = 1; renderReports(); });
});

// ============================================================
// ADMIN SUPPORT TICKETS MANAGEMENT
// ============================================================
let supportTicketsCache = [];

const ADMIN_SUPPORT_CATS = {
  billing_wallet: "Wallet & Billing",
  refund_review: "Refund Review",
  safety_complaint: "Safety Complaint",
  technical_audio: "Audio / Technical",
  host_earnings: "Host Earnings / Payout",
  privacy_dpdp: "Privacy / DPDP",
  other: "Other",
};

async function loadSupportTicketsAdmin() {
  const errEl = document.getElementById("supportActionErr");
  if (errEl) errEl.textContent = "";
  try {
    const res = await fetch("/api/admin/support/tickets", {
      headers: adminAuthHeaders(false),
    });
    if (!res.ok) return;
    const data = await res.json();
    supportTicketsCache = Array.isArray(data.tickets) ? data.tickets : [];
    const escBadge = document.getElementById("supportEscalatedBadge");
    if (escBadge) {
      const escCount = Number(data.summary?.escalated || 0);
      escBadge.textContent = `${escCount} Escalated`;
      escBadge.classList.toggle("hidden", escCount === 0);
    }
    renderSupportTicketsAdmin();
  } catch {}
}

function renderSupportTicketsAdmin() {
  const tbody = document.getElementById("supportTicketsTable");
  if (!tbody) return;
  const q = (document.getElementById("supportSearch")?.value || "").trim().toLowerCase();
  const stFlt = document.getElementById("supportStatusFilter")?.value || "all";
  const priFlt = document.getElementById("supportPriorityFilter")?.value || "all";
  const roleFlt = document.getElementById("supportRoleFilter")?.value || "all";

  const filtered = supportTicketsCache.filter((t) => {
    if (stFlt !== "all" && t.status !== stFlt) return false;
    if (priFlt !== "all" && t.priority !== priFlt) return false;
    if (roleFlt !== "all" && t.requesterRole !== roleFlt) return false;
    if (!q) return true;
    return (
      String(t.ticketCode || "").toLowerCase().includes(q) ||
      String(t.subject || "").toLowerCase().includes(q) ||
      String(t.description || "").toLowerCase().includes(q) ||
      String(t.requesterName || "").toLowerCase().includes(q) ||
      String(t.requesterMasked || "").toLowerCase().includes(q) ||
      String(t.relatedRef || "").toLowerCase().includes(q)
    );
  });

  tbody.textContent = "";
  if (filtered.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 7;
    td.className = "muted";
    td.textContent = "No support tickets match the current filter.";
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  filtered.forEach((t) => {
    const tr = document.createElement("tr");
    if (t.priority === "escalated" && t.status !== "resolved") {
      tr.style.background = "rgba(248, 113, 113, 0.10)";
    }

    const tdCode = document.createElement("td");
    tdCode.textContent = t.ticketCode;
    tr.appendChild(tdCode);

    const tdPri = document.createElement("td");
    const priSpan = document.createElement("span");
    priSpan.className = t.priority === "escalated" ? "badge-src suspended" : "badge-src";
    priSpan.textContent = t.priority === "escalated" ? "ESCALATED" : "Normal";
    tdPri.appendChild(priSpan);
    tr.appendChild(tdPri);

    const tdFrom = document.createElement("td");
    const fromStrong = document.createElement("strong");
    fromStrong.textContent = `${t.requesterRole.toUpperCase()} • ${t.requesterName || "User"}`;
    const fromSub = document.createElement("div");
    fromSub.className = "muted";
    fromSub.textContent = t.requesterMasked;
    tdFrom.appendChild(fromStrong);
    tdFrom.appendChild(fromSub);
    tr.appendChild(tdFrom);

    const tdDetails = document.createElement("td");
    const catLine = document.createElement("div");
    const catBadge = document.createElement("span");
    catBadge.className = "badge-src";
    catBadge.textContent = ADMIN_SUPPORT_CATS[t.category] || t.category;
    catLine.appendChild(catBadge);
    if (t.relatedRef) {
      const refSpan = document.createElement("span");
      refSpan.className = "muted";
      refSpan.style.marginLeft = "6px";
      refSpan.textContent = `Ref: ${t.relatedRef}`;
      catLine.appendChild(refSpan);
    }
    tdDetails.appendChild(catLine);

    const subjDiv = document.createElement("div");
    subjDiv.style.cssText = "font-weight:700;margin-top:4px;";
    subjDiv.textContent = t.subject;
    tdDetails.appendChild(subjDiv);

    const descDiv = document.createElement("div");
    descDiv.className = "muted";
    descDiv.style.cssText = "white-space:pre-wrap;word-break:break-word;margin-top:2px;";
    descDiv.textContent = t.description;
    tdDetails.appendChild(descDiv);

    if (t.adminReply) {
      const repDiv = document.createElement("div");
      repDiv.style.cssText = "color:#a7f3d0;font-size:0.82rem;margin-top:4px;";
      repDiv.textContent = `User Reply: ${t.adminReply}`;
      tdDetails.appendChild(repDiv);
    }
    if (t.adminPrivateNote) {
      const noteDiv = document.createElement("div");
      noteDiv.style.cssText = "color:#fde68a;font-size:0.8rem;margin-top:2px;";
      noteDiv.textContent = `Private Note: ${t.adminPrivateNote}`;
      tdDetails.appendChild(noteDiv);
    }
    tr.appendChild(tdDetails);

    const tdSt = document.createElement("td");
    const stSpan = document.createElement("span");
    stSpan.className =
      t.status === "resolved"
        ? "badge-src approved"
        : t.status === "in_progress"
        ? "badge-src call"
        : "badge-src pending";
    stSpan.textContent = t.status === "in_progress" ? "In Progress" : t.status === "resolved" ? "Resolved" : "Open";
    tdSt.appendChild(stSpan);
    tr.appendChild(tdSt);

    const tdTime = document.createElement("td");
    tdTime.className = "muted";
    tdTime.textContent = t.updatedAt ? new Date(t.updatedAt).toLocaleString() : "";
    tr.appendChild(tdTime);

    const tdAct = document.createElement("td");
    tdAct.style.cssText = "display:flex;gap:6px;flex-wrap:wrap;";

    const btnUpdate = document.createElement("button");
    btnUpdate.className = "btn btn-green";
    btnUpdate.textContent = "Reply / Status";
    btnUpdate.addEventListener("click", () => updateSupportTicketPrompt(t));
    tdAct.appendChild(btnUpdate);

    const btnEsc = document.createElement("button");
    btnEsc.className = t.priority === "escalated" ? "btn btn-muted" : "btn btn-red";
    btnEsc.textContent = t.priority === "escalated" ? "De-escalate" : "Escalate";
    btnEsc.addEventListener("click", () => toggleSupportTicketEscalation(t));
    tdAct.appendChild(btnEsc);

    tr.appendChild(tdAct);
    tbody.appendChild(tr);
  });
}

async function updateSupportTicketPrompt(ticket) {
  const errEl = document.getElementById("supportActionErr");
  if (errEl) errEl.textContent = "";
  const statusInput = prompt(
    `Set status for ${ticket.ticketCode} (open / in_progress / resolved):`,
    ticket.status || "in_progress"
  );
  if (statusInput === null) return;
  const nextStatus = statusInput.trim().toLowerCase();
  if (!["open", "in_progress", "resolved"].includes(nextStatus)) {
    if (errEl) errEl.textContent = "Status must be open, in_progress, or resolved.";
    return;
  }
  const replyInput = prompt(
    `User-visible reply for ${ticket.ticketCode} (shown in user's My Tickets):`,
    ticket.adminReply || ""
  );
  if (replyInput === null) return;
  const noteInput = prompt(
    `Private Admin action note for ${ticket.ticketCode} (NOT shown to user):`,
    ticket.adminPrivateNote || ""
  );
  if (noteInput === null) return;

  const res = await fetch(`/api/admin/support/tickets/${encodeURIComponent(ticket.ticketCode)}`, {
    method: "POST",
    headers: adminAuthHeaders(true),
    body: JSON.stringify({
      status: nextStatus,
      adminReply: replyInput,
      adminPrivateNote: noteInput,
    }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (errEl) errEl.textContent = data.error || "Could not update support ticket.";
    return;
  }
  showBanner(`Support ticket ${ticket.ticketCode} updated (${nextStatus}).`);
  loadOverview();
}

async function toggleSupportTicketEscalation(ticket) {
  const errEl = document.getElementById("supportActionErr");
  if (errEl) errEl.textContent = "";
  const nextPriority = ticket.priority === "escalated" ? "normal" : "escalated";
  const noteInput = prompt(
    nextPriority === "escalated"
      ? `Private escalation note for ${ticket.ticketCode}:`
      : `Private de-escalation note for ${ticket.ticketCode}:`,
    ticket.adminPrivateNote || ""
  );
  if (noteInput === null) return;

  const res = await fetch(`/api/admin/support/tickets/${encodeURIComponent(ticket.ticketCode)}`, {
    method: "POST",
    headers: adminAuthHeaders(true),
    body: JSON.stringify({
      priority: nextPriority,
      adminPrivateNote: noteInput,
    }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (errEl) errEl.textContent = data.error || "Could not update ticket priority.";
    return;
  }
  showBanner(`Ticket ${ticket.ticketCode} priority set to ${nextPriority}.`);
  loadOverview();
}

["supportSearch", "supportStatusFilter", "supportPriorityFilter", "supportRoleFilter"].forEach((id) => {
  document.getElementById(id)?.addEventListener("input", () => renderSupportTicketsAdmin());
});
