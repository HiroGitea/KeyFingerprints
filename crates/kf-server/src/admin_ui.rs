/// Built-in single-page Web Admin Console served at `GET /admin` (`Cache-Control: no-store`).
///
/// Zero external CDN or build dependencies; talks directly to `/v1/admin/*` using the operator's
/// Admin Bearer key kept strictly in browser `sessionStorage`.
pub const ADMIN_UI_HTML: &str = r##"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>KeyFingerprints Admin Console</title>
<style>
  :root {
    --bg: #0f1117; --surface: #171a23; --surface2: #1f2430; --border: #2b3245;
    --fg: #e6e9f2; --muted: #8b95ad; --accent: #5b8cff;
    --ok: #2ecc71; --warn: #f5a623; --bad: #ff5c6c;
  }
  @media (prefers-color-scheme: light) {
    :root {
      --bg: #f5f7fb; --surface: #ffffff; --surface2: #eef2f9; --border: #d7deeb;
      --fg: #182032; --muted: #5a657d; --accent: #2f6bff;
      --ok: #1f9d55; --warn: #c77c02; --bad: #d93045;
    }
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--fg); line-height: 1.45; }
  header { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between; padding: 14px 20px; background: var(--surface); border-bottom: 1px solid var(--border); position: sticky; top: 0; z-index: 10; }
  h1 { font-size: 16px; margin: 0; letter-spacing: .2px; }
  .auth-bar { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  input, button, select { background: var(--surface2); color: var(--fg); border: 1px solid var(--border); border-radius: 6px; padding: 6px 10px; font-size: 13px; }
  button { cursor: pointer; font-weight: 500; }
  button.primary { background: var(--accent); color: #fff; border-color: var(--accent); }
  button.danger { color: var(--bad); border-color: var(--bad); background: transparent; }
  button.sm { padding: 3px 7px; font-size: 12px; }
  button:hover { opacity: .9; }
  main { max-width: 1240px; margin: 0 auto; padding: 18px 20px 40px; display: grid; gap: 16px; }
  .tabs { display: flex; gap: 8px; border-bottom: 1px solid var(--border); padding-bottom: 10px; }
  .tab { background: transparent; border: 1px solid transparent; color: var(--muted); }
  .tab.active { background: var(--surface); border-color: var(--border); color: var(--fg); }
  .card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
  .card h2 { font-size: 15px; margin: 0 0 12px; display: flex; justify-content: space-between; align-items: center; }
  .grid-stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; margin-bottom: 12px; }
  .stat { background: var(--surface2); border-radius: 8px; padding: 10px 12px; }
  .stat .label { font-size: 11px; color: var(--muted); text-transform: uppercase; }
  .stat .val { font-size: 20px; font-weight: 700; margin-top: 2px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--muted); font-weight: 600; font-size: 12px; }
  .badge { display: inline-block; padding: 2px 7px; border-radius: 99px; font-size: 11px; font-weight: 600; text-transform: uppercase; }
  .b-allow { background: rgba(46,204,113,.16); color: var(--ok); }
  .b-step_up { background: rgba(245,166,35,.16); color: var(--warn); }
  .b-deny { background: rgba(255,92,108,.18); color: var(--bad); }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
  .muted { color: var(--muted); font-size: 12px; }
  .bits { display: flex; gap: 4px; margin-top: 8px; flex-wrap: wrap; }
  .bit { width: 16px; height: 22px; border-radius: 3px; background: var(--ok); opacity: .75; }
  .bit.anom { background: var(--bad); opacity: 1; }
  .bar-wrap { width: 100%; height: 10px; background: var(--surface2); border-radius: 6px; overflow: hidden; margin-top: 6px; }
  .bar-fill { height: 100%; background: var(--accent); transition: width .2s; }
  .hidden { display: none; }
  .toast { position: fixed; bottom: 18px; right: 18px; background: var(--surface2); border: 1px solid var(--border); padding: 10px 14px; border-radius: 8px; font-size: 13px; box-shadow: 0 6px 20px rgba(0,0,0,.3); }
  .actions { display: flex; gap: 4px; flex-wrap: wrap; }
</style>
</head>
<body>
<header>
  <h1>KeyFingerprints Admin Console</h1>
  <div class="auth-bar">
    <input id="adminKey" type="password" placeholder="Admin Bearer Key" size="28" autocomplete="off">
    <button class="primary" onclick="saveKeyAndLoad()">Connect</button>
    <button onclick="refreshActive()">Refresh</button>
    <button onclick="exportFeedbackJson()">Export ML Dataset</button>
  </div>
</header>

<main>
  <div class="tabs">
    <button class="tab active" data-tab="audit" onclick="switchTab('audit')">Audit &amp; Feedback</button>
    <button class="tab" data-tab="account" onclick="switchTab('account')">Account Inspector</button>
    <button class="tab" data-tab="ml" onclick="switchTab('ml')">FTRL ML Calibrator</button>
  </div>

  <section id="panel-audit" class="card">
    <h2>
      <span>Recent Risk &amp; Anomaly Audit Stream</span>
      <span class="auth-bar">
        <input id="auditAccountFilter" placeholder="Filter account_id (optional)" size="22">
        <button class="sm" onclick="loadAudit()">Apply</button>
      </span>
    </h2>
    <div style="overflow-x:auto">
      <table>
        <thead>
          <tr><th>Time</th><th>Account / Device</th><th>Event</th><th>Decision</th><th>Score / Anom%</th><th>Reasons</th><th>ML Feedback</th></tr>
        </thead>
        <tbody id="auditRows"><tr><td colspan="7" class="muted">Enter Admin Bearer Key and click Connect.</td></tr></tbody>
      </table>
    </div>
  </section>

  <section id="panel-account" class="card hidden">
    <h2>
      <span>Account Anomaly Rate &amp; Trusted Devices</span>
      <span class="auth-bar">
        <input id="inspectAccountId" placeholder="account_id (e.g. alice)" size="24">
        <button class="primary sm" onclick="loadAccount()">Inspect</button>
      </span>
    </h2>
    <div id="accountSummary" class="muted">Enter an account_id to inspect its rolling Netdata-style anomaly rate and device bindings.</div>
    <div style="overflow-x:auto;margin-top:14px">
      <table>
        <thead><tr><th>Device ID</th><th>Label</th><th>Status</th><th>Bound At</th><th>Last Seen</th><th>Actions</th></tr></thead>
        <tbody id="deviceRows"></tbody>
      </table>
    </div>
  </section>

  <section id="panel-ml" class="card hidden">
    <h2><span>Online FTRL-Proximal Calibrator</span></h2>
    <div id="mlStats" class="grid-stats"></div>
    <div id="mlWeights"></div>
    <h2 style="margin-top:18px"><span>Recent Labeled Feedback Samples</span></h2>
    <div style="overflow-x:auto">
      <table>
        <thead><tr><th>Time</th><th>Audit ID</th><th>Account</th><th>Label</th><th>Features</th><th>Note</th></tr></thead>
        <tbody id="feedbackRows"></tbody>
      </table>
    </div>
  </section>
</main>

<div id="toast" class="toast hidden"></div>

<script>
const KEY_STORAGE = "kf_admin_bearer_key";
let activeTab = "audit";

function getKey() {
  return document.getElementById("adminKey").value.trim() || sessionStorage.getItem(KEY_STORAGE) || "";
}
function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(window.__t);
  window.__t = setTimeout(() => el.classList.add("hidden"), 3200);
}
async function api(path, opts = {}) {
  const key = getKey();
  if (!key) throw new Error("Admin key required");
  const headers = Object.assign({ "Authorization": "Bearer " + key }, opts.headers || {});
  const resp = await fetch(path, Object.assign({}, opts, { headers }));
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(data.error || ("HTTP " + resp.status));
  return data;
}
function fmtTs(ts) {
  if (!ts) return "-";
  return new Date(ts * 1000).toLocaleString();
}
function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, c => ({ "&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;" }[c]));
}
function badge(dec) {
  return `<span class="badge b-${esc(dec)}">${esc(dec)}</span>`;
}
function switchTab(name) {
  activeTab = name;
  document.querySelectorAll(".tab").forEach(b => b.classList.toggle("active", b.dataset.tab === name));
  ["audit","account","ml"].forEach(p => document.getElementById("panel-" + p).classList.toggle("hidden", p !== name));
  refreshActive();
}
function saveKeyAndLoad() {
  const k = document.getElementById("adminKey").value.trim();
  if (k) sessionStorage.setItem(KEY_STORAGE, k);
  refreshActive();
}
function refreshActive() {
  if (!getKey()) return;
  if (activeTab === "audit") loadAudit();
  if (activeTab === "account" && document.getElementById("inspectAccountId").value.trim()) loadAccount();
  if (activeTab === "ml") loadMl();
}

async function loadAudit() {
  try {
    const acc = document.getElementById("auditAccountFilter").value.trim();
    const qs = acc ? `?account_id=${encodeURIComponent(acc)}&limit=80` : "?limit=80";
    const rows = await api("/v1/admin/audit" + qs);
    const tbody = document.getElementById("auditRows");
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="muted">No audit events recorded yet.</td></tr>';
      return;
    }
    tbody.innerHTML = rows.map(r => {
      const reasons = (r.reasons || []).map(x => `<div class="muted"><span class="mono">${esc(x.signal)}</span> (+${x.contribution})</div>`).join("");
      const accLink = r.account_id ? `<a href="#" style="color:var(--accent)" onclick="jumpAccount('${esc(r.account_id)}');return false">${esc(r.account_id)}</a>` : "-";
      return `<tr>
        <td class="muted">${esc(fmtTs(r.created_at))}</td>
        <td><div>${accLink}</div><div class="mono muted">${esc(r.device_id || "-")}</div></td>
        <td class="mono">${esc(r.event_type)}</td>
        <td>${badge(r.effective_decision)}${r.decision !== r.effective_decision ? `<div class="muted">raw: ${esc(r.decision)}</div>` : ""}</td>
        <td class="mono">${r.risk_score} / ${(r.anomaly_rate * 100).toFixed(0)}%</td>
        <td>${reasons || '<span class="muted">-</span>'}</td>
        <td class="actions">
          <button class="sm" onclick="submitFeedback('${esc(r.id)}','false_positive')">FP</button>
          <button class="sm danger" onclick="submitFeedback('${esc(r.id)}','confirmed_sharing')">Share</button>
          <button class="sm danger" onclick="submitFeedback('${esc(r.id)}','confirmed_takeover')">Takeover</button>
          <button class="sm danger" onclick="submitFeedback('${esc(r.id)}','confirmed_bot')">Bot</button>
        </td>
      </tr>`;
    }).join("");
  } catch (e) { toast("Load audit failed: " + e.message); }
}

function jumpAccount(accId) {
  document.getElementById("inspectAccountId").value = accId;
  switchTab("account");
}

async function submitFeedback(auditId, label) {
  try {
    const res = await api("/v1/admin/feedback", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ audit_id: auditId, label })
    });
    toast(`Feedback saved (${label}). Total labeled: ${res.labeled_samples}`);
  } catch (e) { toast("Feedback error: " + e.message); }
}

async function loadAccount() {
  const acc = document.getElementById("inspectAccountId").value.trim();
  if (!acc) return;
  try {
    const [anom, devs] = await Promise.all([
      api(`/v1/admin/accounts/${encodeURIComponent(acc)}/anomaly`),
      api(`/v1/admin/accounts/${encodeURIComponent(acc)}/devices`)
    ]);
    const ratePct = (anom.anomaly_rate * 100).toFixed(1);
    const thresh = anom.extra && anom.extra.adaptive_threshold != null ? Number(anom.extra.adaptive_threshold).toFixed(2) : "-";
    const bits = (anom.rolling_window_bits || []).map(b => `<div class="bit ${b ? 'anom' : ''}" title="${b ? 'Anomalous' : 'Normal'}"></div>`).join("");
    document.getElementById("accountSummary").innerHTML = `
      <div class="grid-stats">
        <div class="stat"><div class="label">Rolling Anomaly Rate</div><div class="val">${ratePct}%</div><div class="bar-wrap"><div class="bar-fill" style="width:${Math.min(100, anom.anomaly_rate*100)}%;background:${anom.anomaly_rate>=0.7?'var(--bad)':anom.anomaly_rate>=0.45?'var(--warn)':'var(--ok)'}"></div></div></div>
        <div class="stat"><div class="label">Adaptive Threshold</div><div class="val">${thresh}</div><div class="muted">Consecutive: ${anom.consecutive_anomalous_windows}</div></div>
        <div class="stat"><div class="label">Baseline Logins</div><div class="val">${anom.baseline_events}</div><div class="muted">${anom.baseline_mature ? 'Mature' : 'Warming up'}</div></div>
        <div class="stat"><div class="label">Active Devices</div><div class="val">${anom.active_device_count}</div><div class="muted">ASNs: ${esc((anom.known_asns || []).join(', ') || '-')}</div></div>
      </div>
      <div class="muted">Rolling Window Anomaly Strip (oldest → newest):</div>
      <div class="bits">${bits || '<span class="muted">No finalized windows yet</span>'}</div>`;

    const tbody = document.getElementById("deviceRows");
    tbody.innerHTML = devs.length ? devs.map(d => `<tr>
      <td class="mono">${esc(d.device_id)}</td>
      <td>${esc(d.label || "-")}</td>
      <td>${d.revoked_at ? badge("deny") + ' <span class="muted">revoked</span>' : badge("allow")}</td>
      <td class="muted">${esc(fmtTs(d.bound_at))}</td>
      <td class="muted">${esc(fmtTs(d.last_seen_at))}</td>
      <td class="actions">
        ${d.revoked_at ? "" : `<button class="sm danger" onclick="revokeDevice('${esc(acc)}','${esc(d.device_id)}')">Revoke</button>`}
        <button class="sm danger" onclick="blockDevice('${esc(d.device_id)}',true)">Global Block</button>
        <button class="sm" onclick="blockDevice('${esc(d.device_id)}',false)">Unblock</button>
      </td>
    </tr>`).join("") : '<tr><td colspan="6" class="muted">No devices bound to this account.</td></tr>';
  } catch (e) { toast("Account inspect failed: " + e.message); }
}

async function revokeDevice(acc, dev) {
  try {
    await api(`/v1/admin/accounts/${encodeURIComponent(acc)}/devices/${encodeURIComponent(dev)}`, { method: "DELETE" });
    toast("Revoked device and active sessions.");
    loadAccount();
  } catch (e) { toast("Revoke failed: " + e.message); }
}

async function blockDevice(dev, blocked) {
  try {
    await api(`/v1/admin/devices/${encodeURIComponent(dev)}/block`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ blocked, reason: blocked ? "blocked via admin console" : null })
    });
    toast(blocked ? "Device globally blocked." : "Device unblocked.");
    loadAccount();
  } catch (e) { toast("Block failed: " + e.message); }
}

async function loadMl() {
  try {
    const data = await api("/v1/admin/feedback?limit=100");
    document.getElementById("mlStats").innerHTML = `
      <div class="stat"><div class="label">Labeled Samples</div><div class="val">${data.labeled_samples}</div></div>
      <div class="stat"><div class="label">Confirmed Risks (y=1)</div><div class="val" style="color:var(--bad)">${data.positive_samples}</div></div>
      <div class="stat"><div class="label">False Positives (y=0)</div><div class="val" style="color:var(--ok)">${data.negative_samples}</div></div>`;
    const weights = data.weights || {};
    document.getElementById("mlWeights").innerHTML = Object.entries(weights).map(([k, v]) => `
      <div style="margin-bottom:8px">
        <div style="display:flex;justify-content:space-between"><span class="mono">${esc(k)}</span><span class="mono">${Number(v).toFixed(3)}</span></div>
        <div class="bar-wrap"><div class="bar-fill" style="width:${Math.min(100, Math.abs(Number(v)) / 4 * 100)}%"></div></div>
      </div>`).join("");
    const rows = data.samples || [];
    document.getElementById("feedbackRows").innerHTML = rows.length ? rows.map(s => `<tr>
      <td class="muted">${esc(fmtTs(s.created_at))}</td>
      <td class="mono">${esc(s.audit_id || "-")}</td>
      <td>${esc(s.account_id || "-")}</td>
      <td>${badge(s.label === "false_positive" ? "allow" : "deny")} <span class="mono">${esc(s.label)}</span></td>
      <td class="mono muted">${esc(JSON.stringify(s.features))}</td>
      <td class="muted">${esc(s.note || "-")}</td>
    </tr>`).join("") : '<tr><td colspan="6" class="muted">No labeled samples yet.</td></tr>';
  } catch (e) { toast("Load ML failed: " + e.message); }
}

async function exportFeedbackJson() {
  try {
    const data = await api("/v1/admin/feedback?limit=2000");
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "kf-feedback-dataset.json";
    a.click();
    URL.revokeObjectURL(a.href);
  } catch (e) { toast("Export failed: " + e.message); }
}

window.addEventListener("DOMContentLoaded", () => {
  const saved = sessionStorage.getItem(KEY_STORAGE);
  if (saved) {
    document.getElementById("adminKey").value = saved;
    loadAudit();
  }
});
</script>
</body>
</html>
"##;
