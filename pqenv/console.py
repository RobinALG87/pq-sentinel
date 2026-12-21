# SPDX-License-Identifier: Apache-2.0
"""Self-contained dark-mode Web Operations Console for PQ-Sentinel (pqenv v2).

WARNING: Local research prototype only. Never use with real production keys or real traffic.

Security properties:
- The console script is NOT inline. It is served from the same-origin
  route `/console.js` (see `render_console_js` / `CONSOLE_JS`), so the CSP can
  use `script-src 'self'` without `'unsafe-inline'` (default-src 'none' kept).
- No private key JSON is ever accepted, displayed, or handled in the console.
  Key generation is admin-only and server-held; the console only ever sees
  PUBLIC keys and key IDs. Seal/open/admit reference server-held key IDs.
- The kill-switch UI has NO admin-key textarea and NO sender-key fallback; the
  server signs with its registry-held admin key after admin-token auth.
- Admin operations require a separate admin token (X-PQEnv-Admin-Token).
- Styles are served from the same-origin route `/console.css`
  (`render_console_css`) and no inline `style=` attribute is used, so the CSP
  is `style-src 'self'` — no 'unsafe-inline' anywhere in the policy.
- "List Key IDs" calls POST /api/v1/admin/keys.
- Only `Authorization: Bearer` is sent (no duplicate X-PQEnv-Token), and the
  admin token header is attached ONLY to admin routes (ADMIN_PATHS).
- Stored tokens are never written back into the password inputs.
"""

from __future__ import annotations

import html

DEFAULT_BANNER_NOTE = (
    "SYNTHETIC BETA WORKBENCH — NOT EXTERNALLY AUDITED — "
    "NO REAL KEYS OR PRODUCTION TRAFFIC"
)

CONSOLE_JS_ROUTE = "/console.js"
CONSOLE_CSS_ROUTE = "/console.css"

_CONSOLE_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>PQ-Sentinel — Post-Quantum Operations Console</title>
  <link rel="stylesheet" href="/console.css">
</head>
<body>
  <div class="banner">__BANNER_NOTE__</div>

  <header>
    <div class="brand">
      <h1>PQ-Sentinel <span class="pill" id="health-pill">Checking daemon...</span></h1>
      <p>Crypto Posture Scanner · Live TLS Auditor · Hybrid Envelope Lab · Stateful Admission &amp; Audit</p>
    </div>
    <div class="auth-bar">
      <input id="api-token-input" class="token-input" type="password" autocomplete="off" placeholder="Daemon bearer token">
      <input id="admin-token-input" class="token-input" type="password" autocomplete="off" placeholder="Admin token (X-PQEnv-Admin-Token)">
      <button class="btn" id="save-token-btn" type="button">Set Tokens</button>
      <button class="btn secondary" id="clear-token-btn" type="button">Clear</button>
      <span class="pill warn" id="auth-status-pill">No token</span>
    </div>
  </header>

  <nav class="tabs" id="nav-tabs">
    <button class="active" data-tab="posture">1. Posture &amp; CBOM</button>
    <button data-tab="tls">2. Live TLS Auditor</button>
    <button data-tab="envelope">3. Hybrid Envelope Lab</button>
    <button data-tab="admission">4. Policy, Admission &amp; Audit</button>
    <button data-tab="queue">5. Untrusted Queue Demo</button>
  </nav>

  <main>
    <div id="global-error"></div>

    <!-- Panel 1: Posture & CBOM -->
    <section class="panel active" id="tab-posture">
      <div class="card">
        <h2>Crypto Posture &amp; CycloneDX 1.6 CBOM Scanner</h2>
        <div class="row">
          <label>Target Path
            <input id="scan-target" value="." placeholder="Path to scan">
          </label>
          <label>Compliance Profile
            <select id="scan-profile">
              <option value="nsa-pp-26-4956">nsa-pp-26-4956</option>
              <option value="cnsa-2.0">cnsa-2.0</option>
              <option value="eu-nis2">eu-nis2</option>
              <option value="ncsc-uk">ncsc-uk</option>
            </select>
          </label>
          <button class="btn" id="run-scan-btn" type="button">Run Posture Scan</button>
          <button class="btn secondary" id="download-cbom-btn" type="button" disabled>Download CBOM JSON</button>
        </div>
        <div id="scan-summary"></div>
      </div>
      <div class="card hidden" id="scan-findings-card">
        <h3>Findings</h3>
        <div id="scan-findings-table"></div>
      </div>
    </section>

    <!-- Panel 2: Live TLS Auditor -->
    <section class="panel" id="tab-tls">
      <div class="card">
        <h2>Live TLS Endpoint Auditor</h2>
        <p class="muted-note">
          Targets are restricted to the server-configured exact allowlist (host:port).
          Private/loopback targets require explicit server-side opt-in.
        </p>
        <div class="row">
          <label>Host
            <input id="tls-host" placeholder="allowlisted host">
          </label>
          <label class="label-narrow">Port
            <input id="tls-port" type="number" value="443" min="1" max="65535">
          </label>
          <label>Compliance Profile
            <select id="tls-profile">
              <option value="nsa-pp-26-4956">nsa-pp-26-4956</option>
              <option value="cnsa-2.0">cnsa-2.0</option>
              <option value="eu-nis2">eu-nis2</option>
              <option value="ncsc-uk">ncsc-uk</option>
            </select>
          </label>
          <button class="btn" id="run-tls-btn" type="button">Probe Endpoint</button>
        </div>
        <div id="tls-result"></div>
      </div>
    </section>

    <!-- Panel 3: Hybrid Envelope Lab (server-held keys, key IDs only) -->
    <section class="panel" id="tab-envelope">
      <div class="card">
        <h2>Registered Cryptographic Suites (0x0001..0x0004)</h2>
        <div id="suite-catalog">Loading suites...</div>
      </div>
      <div class="card">
        <h2>Server-Held Key Registry (admin operation — private keys never leave the server)</h2>
        <div class="row">
          <label>Suite
            <select id="env-suite">
              <option value="0x0001">0x0001 (hybrid-mlkem768-x25519)</option>
              <option value="0x0002">0x0002 (hybrid-mlkem1024-p384)</option>
              <option value="0x0003">0x0003 (pqonly-mlkem1024-cnsa2)</option>
              <option value="0x0004">0x0004 (hybrid-mlkem1024-x448-chacha20)</option>
            </select>
          </label>
          <button class="btn" id="env-keygen-btn" type="button">Generate Server-Held Key Set (admin)</button>
          <button class="btn secondary" id="env-list-keys-btn" type="button">List Key IDs (admin)</button>
        </div>
        <div class="grid-2">
          <label>Sender Signing Key ID
            <input id="env-sender-key-id" placeholder="64-hex from key generation">
          </label>
          <label>Recipient Encryption Key ID
            <input id="env-recip-key-id" placeholder="64-hex from key generation">
          </label>
        </div>
        <div id="env-keygen-output"></div>
      </div>
      <div class="card">
        <h2>Envelope Seal / Inspect / Open Lab (route-bound policy)</h2>
        <div class="row">
          <label>Route ID
            <input id="env-route-id" value="route-demo">
          </label>
          <label>Plaintext (UTF-8)
            <input id="env-plaintext" value="Synthetic PQ-Sentinel envelope payload">
          </label>
        </div>
        <div class="row">
          <button class="btn" id="env-seal-btn" type="button">Seal Envelope</button>
          <button class="btn secondary" id="env-inspect-btn" type="button">Inspect Envelope</button>
          <button class="btn secondary" id="env-open-btn" type="button">Open &amp; Verify</button>
        </div>
        <label>Envelope (Base64)
          <textarea id="env-b64" placeholder="Sealed PQEV1 envelope base64 appears here"></textarea>
        </label>
        <div id="env-output"></div>
      </div>
    </section>

    <!-- Panel 4: Policy, Admission, Quarantine & Audit -->
    <section class="panel" id="tab-admission">
      <div class="grid-2">
        <div class="card">
          <h2>Provision Admission Route (admin)</h2>
          <div class="row">
            <label>Route ID
              <input id="adm-route-id" value="route-demo">
            </label>
            <label>Expected Context
              <input id="adm-context" value="orders/lab">
            </label>
          </div>
          <div class="row">
            <label>Sender Key ID (server-held)
              <input id="adm-sender-id" placeholder="64-hex from key registry">
            </label>
            <label>Recipient Key ID (server-held)
              <input id="adm-recip-id" placeholder="64-hex from key registry">
            </label>
            <label>Admin Key ID (server-held)
              <input id="adm-admin-id" placeholder="64-hex from key registry">
            </label>
          </div>
          <div class="row">
            <button class="btn secondary" id="adm-fill-lab-btn" type="button">Use Lab Key IDs</button>
            <button class="btn" id="adm-provision-btn" type="button">Provision Route</button>
            <button class="btn secondary" id="adm-refresh-routes-btn" type="button">Refresh Routes</button>
          </div>
          <div id="routes-list"></div>
        </div>

        <div class="card">
          <h2>Admit Envelope &amp; Kill-Switch</h2>
          <div class="row">
            <label>Target Route ID
              <input id="adm-deliver-route" value="route-demo">
            </label>
          </div>
          <div class="row">
            <button class="btn" id="adm-deliver-btn" type="button">Admit Lab Envelope</button>
            <button class="btn secondary" id="adm-quarantine-btn" type="button">Load Quarantine</button>
          </div>
          <hr class="divider">
          <h3>Emergency Suite Kill-Switch (admin — server signs with registry-held admin key)</h3>
          <div class="row">
            <label>Retire Suite
              <select id="ks-suite">
                <option value="0x0001">0x0001 (hybrid-mlkem768-x25519)</option>
                <option value="0x0002">0x0002 (hybrid-mlkem1024-p384)</option>
                <option value="0x0003">0x0003 (pqonly-mlkem1024-cnsa2)</option>
                <option value="0x0004">0x0004 (hybrid-mlkem1024-x448-chacha20)</option>
              </select>
            </label>
            <label>Reason
              <input id="ks-reason" value="Emergency advisory kill-switch">
            </label>
          </div>
          <div class="row mt-8">
            <button class="btn danger" id="ks-trigger-btn" type="button">Execute Kill-Switch (Epoch+1)</button>
          </div>
          <div id="adm-output"></div>
        </div>
      </div>

      <div class="card">
        <div class="row space-between">
          <h2 class="flush">Hash-Chain Audit Ledger Verification</h2>
          <button class="btn" id="audit-verify-btn" type="button">Verify SHA3-256 Chain</button>
        </div>
        <div id="audit-output"></div>
      </div>
    </section>

    <!-- Panel 5: Untrusted Queue Adversarial Demo -->
    <section class="panel" id="tab-queue">
      <div class="card">
        <h2>Untrusted Queue Adversarial Simulation</h2>
        <p class="muted-note-lg">
          Runs an in-memory untrusted broker + SQLite WAL outbox/inbox simulation verifying
          non-cumulative token defer/ack, replay blocking, ciphertext tamper detection, garbage
          frame rejection, and policy-cutover reissue.
        </p>
        <div class="row">
          <button class="btn" id="run-queue-demo-btn" type="button">Run Adversarial Queue Demo</button>
        </div>
        <div id="queue-demo-output"></div>
      </div>
    </section>
  </main>

  <script src="/console.js" defer></script>
</body>
</html>
"""

# ---------------------------------------------------------------------------
# Console JavaScript — served from the same-origin route `/console.js`.
#
# NO private key material is ever handled here. Key generation is
# admin-only and server-held; only PUBLIC keys and key IDs appear in this
# script. The kill-switch sends no key material — the server signs with its
# registry-held admin key after admin-token authentication.
# ---------------------------------------------------------------------------

CONSOLE_JS = r"""
(() => {
  "use strict";
  const TOKEN_KEY = "pqsentinel_api_token";
  const ADMIN_TOKEN_KEY = "pqsentinel_admin_token";
  // The admin token is attached ONLY to admin routes (least privilege).
  const ADMIN_PATHS = new Set([
    "/api/v1/routes/provision",
    "/api/v1/routes/suspend",
    "/api/v1/routes/resume",
    "/api/v1/policy/apply",
    "/api/v1/policy/killswitch",
    "/api/v1/envelope/keygen",
    "/api/v1/admin/keys",
  ]);
  let lastCbom = null;
  let labKeyIds = { sender: "", recipient: "", admin: "" };

  function esc(v) {
    return String(v ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function getToken() {
    return sessionStorage.getItem(TOKEN_KEY) || "";
  }

  function getAdminToken() {
    return sessionStorage.getItem(ADMIN_TOKEN_KEY) || "";
  }

  function updateTokenUi() {
    const tok = getToken();
    const pill = document.getElementById("auth-status-pill");
    // Never write stored tokens back into the DOM.
    document.getElementById("api-token-input").value = "";
    document.getElementById("admin-token-input").value = "";
    if (tok) {
      pill.textContent = getAdminToken() ? "Token + admin active" : "Token active";
      pill.className = "pill ok";
    } else {
      pill.textContent = "No token";
      pill.className = "pill warn";
    }
  }

  function ensureToken() {
    let tok = getToken();
    if (!tok) {
      const entered = window.prompt("Enter PQ-Sentinel API token (printed on daemon startup):");
      if (entered && entered.trim()) {
        tok = entered.trim();
        sessionStorage.setItem(TOKEN_KEY, tok);
        updateTokenUi();
      }
    }
    return tok;
  }

  function showError(msg) {
    const box = document.getElementById("global-error");
    if (!msg) {
      box.innerHTML = "";
      return;
    }
    box.innerHTML = `<div class="error-box"><strong>Error:</strong> ${esc(msg)}</div>`;
  }

  async function apiFetch(path, options = {}) {
    showError("");
    const headers = new Headers(options.headers || {});
    if (path !== "/api/v1/health") {
      const tok = ensureToken();
      if (tok) {
        headers.set("Authorization", `Bearer ${tok}`);
      }
      if (ADMIN_PATHS.has(path)) {
        const adminTok = getAdminToken();
        if (adminTok) {
          headers.set("X-PQEnv-Admin-Token", adminTok);
        }
      }
    }
    if (options.body && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    const resp = await fetch(path, { ...options, headers });
    const text = await resp.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { error: text || resp.statusText };
    }
    if (!resp.ok) {
      if (resp.status === 401) {
        document.getElementById("auth-status-pill").textContent = "Unauthorized (401)";
        document.getElementById("auth-status-pill").className = "pill bad";
      }
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    return data;
  }

  // Tabs
  document.getElementById("nav-tabs").addEventListener("click", (e) => {
    const btn = e.target.closest("button[data-tab]");
    if (!btn) return;
    const tab = btn.dataset.tab;
    document.querySelectorAll("#nav-tabs button").forEach((b) => b.classList.toggle("active", b === btn));
    document.querySelectorAll("section.panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tab}`));
  });

  // Token controls
  document.getElementById("save-token-btn").addEventListener("click", () => {
    const val = document.getElementById("api-token-input").value.trim();
    const adminVal = document.getElementById("admin-token-input").value.trim();
    // Empty inputs keep the stored value (inputs are cleared after saving);
    // use "Clear" to remove the stored tokens.
    if (val) sessionStorage.setItem(TOKEN_KEY, val);
    if (adminVal) sessionStorage.setItem(ADMIN_TOKEN_KEY, adminVal);
    updateTokenUi();
  });
  document.getElementById("clear-token-btn").addEventListener("click", () => {
    sessionStorage.removeItem(TOKEN_KEY);
    sessionStorage.removeItem(ADMIN_TOKEN_KEY);
    updateTokenUi();
  });

  // Health & Suite catalog
  async function loadHealth() {
    const pill = document.getElementById("health-pill");
    try {
      const h = await apiFetch("/api/v1/health");
      pill.textContent = `Online · v${h.version}`;
      pill.className = "pill ok";
      const rows = (h.suites || []).map((s) => `
        <tr>
          <td><code>${esc(s.suite_id_hex)}</code></td>
          <td><code>${esc(s.name)}</code></td>
          <td>${s.is_hybrid ? "Hybrid" : "Pure PQ"}</td>
          <td>${esc(s.pq_kem)}${s.classical_kem ? " + " + esc(s.classical_kem) : ""}</td>
          <td>${esc(s.pq_sig)}${s.classical_sig ? " + " + esc(s.classical_sig) : ""}</td>
          <td>${esc(s.aead)} / ${esc(s.kdf_hash)}</td>
          <td>${esc(s.signature_security_claim)}</td>
        </tr>
      `).join("");
      document.getElementById("suite-catalog").innerHTML = `
        <table>
          <thead><tr><th>ID</th><th>Name</th><th>Mode</th><th>KEM</th><th>Signature</th><th>AEAD / KDF</th><th>Security Claim</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>`;
    } catch (err) {
      pill.textContent = "Offline";
      pill.className = "pill bad";
      showError(err.message);
    }
  }

  // 1. Posture scan
  document.getElementById("run-scan-btn").addEventListener("click", async () => {
    try {
      const target = document.getElementById("scan-target").value.trim() || ".";
      const profile = document.getElementById("scan-profile").value;
      const res = await apiFetch("/api/v1/posture/scan", {
        method: "POST",
        body: JSON.stringify({ target, profile }),
      });
      const rep = res.report;
      lastCbom = res.cbom;
      document.getElementById("download-cbom-btn").disabled = !lastCbom;
      const sc = rep.severity_counts || {};
      const scoreClass = rep.readiness_score >= 80 ? "score-ok" : (rep.readiness_score >= 50 ? "score-warn" : "score-bad");
      document.getElementById("scan-summary").innerHTML = `
        <div class="row center">
          <div><span class="score-big ${scoreClass}">${esc(rep.readiness_score)}/100</span>
          <span class="muted-sm"> readiness (${esc(rep.profile)})</span></div>
          <span class="pill">Files scanned: ${esc(rep.scanned_files)}</span>
          <span class="pill">CBOM assets: ${esc(rep.assets_count)}</span>
          <span class="sev sev-CRITICAL">CRITICAL: ${esc(sc.CRITICAL || 0)}</span>
          <span class="sev sev-HIGH">HIGH: ${esc(sc.HIGH || 0)}</span>
          <span class="sev sev-MEDIUM">MEDIUM: ${esc(sc.MEDIUM || 0)}</span>
          <span class="sev sev-LOW">LOW: ${esc(sc.LOW || 0)}</span>
          <span class="sev sev-INFO">INFO: ${esc(sc.INFO || 0)}</span>
        </div>`;
      const fRows = (rep.findings || []).map((f) => `
        <tr>
          <td><span class="sev sev-${esc(f.severity)}">${esc(f.severity)}</span></td>
          <td><code>${esc(f.finding_id)}</code></td>
          <td>${esc(f.title)}<br><span class="muted">${esc(f.detail)}</span></td>
          <td><code>${esc(f.file_path)}</code></td>
          <td>${esc(f.recommendation)}</td>
        </tr>`).join("");
      document.getElementById("scan-findings-table").innerHTML = fRows
        ? `<table><thead><tr><th>Severity</th><th>ID</th><th>Finding</th><th>Path</th><th>Recommendation</th></tr></thead><tbody>${fRows}</tbody></table>`
        : `<p class="muted">No findings recorded.</p>`;
      document.getElementById("scan-findings-card").classList.remove("hidden");
    } catch (err) {
      showError(err.message);
    }
  });

  document.getElementById("download-cbom-btn").addEventListener("click", () => {
    if (!lastCbom) return;
    const blob = new Blob([JSON.stringify(lastCbom, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "pqsentinel-cbom-1.6.json";
    a.click();
    URL.revokeObjectURL(url);
  });

  // 2. TLS Probe (allowlist-restricted on the server)
  document.getElementById("run-tls-btn").addEventListener("click", async () => {
    try {
      const host = document.getElementById("tls-host").value.trim();
      const port = parseInt(document.getElementById("tls-port").value, 10) || 443;
      const profile = document.getElementById("tls-profile").value;
      const r = await apiFetch("/api/v1/tls/probe", {
        method: "POST",
        body: JSON.stringify({ host, port, profile }),
      });
      const hasFail = (r.findings || []).some((f) => f.severity === "CRITICAL" || f.severity === "HIGH");
      const cert = r.leaf_cert;
      const certHtml = cert ? `
        <p><strong>Leaf Cert:</strong> <code>${esc(cert.subject)}</code> · Key: <code>${esc(cert.public_key_type)}${cert.public_key_bits ? "-" + esc(cert.public_key_bits) : ""}${cert.public_key_curve ? " (" + esc(cert.public_key_curve) + ")" : ""}</code> · Sig: <code>${esc(cert.signature_algorithm_name)}</code> · Valid: <code>${esc(cert.not_before)}</code> .. <code>${esc(cert.not_after)}</code></p>` : "";
      const fRows = (r.findings || []).map((f) => `
        <tr>
          <td><span class="sev sev-${esc(f.severity)}">${esc(f.severity)}</span></td>
          <td><code>${esc(f.finding_id)}</code></td>
          <td>${esc(f.title)}<br><span class="muted">${esc(f.detail)}</span></td>
          <td>${esc(f.recommendation)}</td>
        </tr>`).join("");
      document.getElementById("tls-result").innerHTML = `
        <div class="mt-12">
          <span class="pill ${hasFail ? "bad" : "ok"}">${hasFail ? "Profile Issues Detected" : "Profile Baseline OK"}</span>
          <span class="pill">Protocol: ${esc(r.negotiated_version || "N/A")}</span>
          <span class="pill">Cipher: ${esc(r.cipher_name || "N/A")} (${esc(r.cipher_bits || "?")} bits)</span>
          <span class="pill ${r.cert_verified ? "ok" : "bad"}">Cert Verified: ${esc(r.cert_verified)}</span>
          <span class="pill ${r.tls12_fallback_accepted ? "bad" : "ok"}">TLS 1.2 Fallback: ${esc(r.tls12_fallback_accepted)}</span>
          <span class="pill warn">PQ KEX: ${esc(r.pq_kex_status)}</span>
          ${certHtml}
          <div class="note-box"><strong>Epistemic Note:</strong> ${esc(r.epistemic_note)}</div>
          <table><thead><tr><th>Severity</th><th>ID</th><th>Finding</th><th>Recommendation</th></tr></thead><tbody>${fRows}</tbody></table>
        </div>`;
    } catch (err) {
      showError(err.message);
    }
  });

  // 3. Envelope Lab — server-held keys, key IDs only (NO private key handling)
  document.getElementById("env-keygen-btn").addEventListener("click", async () => {
    try {
      const suite = document.getElementById("env-suite").value;
      const res = await apiFetch("/api/v1/envelope/keygen", {
        method: "POST",
        body: JSON.stringify({ suite }),
      });
      labKeyIds = {
        sender: res.signing_key_id || "",
        recipient: res.encryption_key_id || "",
        admin: res.admin_key_id || "",
      };
      document.getElementById("env-sender-key-id").value = labKeyIds.sender;
      document.getElementById("env-recip-key-id").value = labKeyIds.recipient;
      document.getElementById("adm-sender-id").value = labKeyIds.sender;
      document.getElementById("adm-recip-id").value = labKeyIds.recipient;
      document.getElementById("adm-admin-id").value = labKeyIds.admin;
      document.getElementById("env-keygen-output").innerHTML = `<div class="note-box">Server-held key set generated for <code>${esc(res.suite_name)}</code> (${esc(res.suite_id_hex)}). Private keys remain inside the server registry; only key IDs and public keys were returned.</div><pre>${esc(JSON.stringify({ signing_key_id: res.signing_key_id, encryption_key_id: res.encryption_key_id, admin_key_id: res.admin_key_id, signing_public: res.signing_public, encryption_public: res.encryption_public, admin_public: res.admin_public }, null, 2))}</pre>`;
    } catch (err) {
      showError(err.message);
    }
  });

  document.getElementById("env-list-keys-btn").addEventListener("click", async () => {
    try {
      const res = await apiFetch("/api/v1/admin/keys", {
        method: "POST",
        body: JSON.stringify({}),
      });
      document.getElementById("env-keygen-output").innerHTML = `<pre>${esc(JSON.stringify(res, null, 2))}</pre>`;
    } catch (err) {
      showError(err.message);
    }
  });

  document.getElementById("env-seal-btn").addEventListener("click", async () => {
    try {
      const route_id = document.getElementById("env-route-id").value.trim();
      const sender_key_id = document.getElementById("env-sender-key-id").value.trim();
      const recipient_key_id = document.getElementById("env-recip-key-id").value.trim();
      const plaintext = document.getElementById("env-plaintext").value;
      const res = await apiFetch("/api/v1/envelope/seal", {
        method: "POST",
        body: JSON.stringify({ route_id, sender_key_id, recipient_key_id, plaintext }),
      });
      document.getElementById("env-b64").value = res.envelope_b64;
      document.getElementById("env-output").innerHTML = `<pre>${esc(JSON.stringify(res.info, null, 2))}</pre>`;
    } catch (err) {
      showError(err.message);
    }
  });

  document.getElementById("env-inspect-btn").addEventListener("click", async () => {
    try {
      const envelope_b64 = document.getElementById("env-b64").value.trim();
      const res = await apiFetch("/api/v1/envelope/inspect", {
        method: "POST",
        body: JSON.stringify({ envelope_b64 }),
      });
      document.getElementById("env-output").innerHTML = `<pre>${esc(JSON.stringify(res.info, null, 2))}</pre>`;
    } catch (err) {
      showError(err.message);
    }
  });

  document.getElementById("env-open-btn").addEventListener("click", async () => {
    try {
      const route_id = document.getElementById("env-route-id").value.trim();
      const envelope_b64 = document.getElementById("env-b64").value.trim();
      const recipient_key_id = document.getElementById("env-recip-key-id").value.trim();
      const sender_key_id = document.getElementById("env-sender-key-id").value.trim();
      const res = await apiFetch("/api/v1/envelope/open", {
        method: "POST",
        body: JSON.stringify({ route_id, envelope_b64, recipient_key_id, sender_key_id }),
      });
      document.getElementById("env-output").innerHTML = `<pre>${esc(JSON.stringify(res, null, 2))}</pre>`;
    } catch (err) {
      showError(err.message);
    }
  });

  // 4. Policy, Admission & Audit
  document.getElementById("adm-fill-lab-btn").addEventListener("click", () => {
    document.getElementById("adm-sender-id").value = labKeyIds.sender || document.getElementById("env-sender-key-id").value.trim();
    document.getElementById("adm-recip-id").value = labKeyIds.recipient || document.getElementById("env-recip-key-id").value.trim();
    document.getElementById("adm-admin-id").value = labKeyIds.admin;
  });

  async function refreshRoutes() {
    try {
      const res = await apiFetch("/api/v1/routes");
      const rows = (res.routes || []).map((r) => `
        <tr>
          <td><code>${esc(r.route_id)}</code></td>
          <td><span class="pill ${r.status === "ACTIVE" ? "ok" : "bad"}">${esc(r.status)}</span></td>
          <td>${esc(r.active_epoch)}</td>
          <td><code>${esc(r.expected_context)}</code></td>
          <td><code>${esc((r.policy.allowed_suites || []).map((x) => "0x" + x.toString(16).padStart(4, "0")).join(", "))}</code></td>
        </tr>`).join("");
      document.getElementById("routes-list").innerHTML = rows
        ? `<table><thead><tr><th>Route</th><th>Status</th><th>Epoch</th><th>Context</th><th>Allowed Suites</th></tr></thead><tbody>${rows}</tbody></table>`
        : `<p class="muted-sm">No routes provisioned yet.</p>`;
    } catch (err) {
      showError(err.message);
    }
  }

  document.getElementById("adm-refresh-routes-btn").addEventListener("click", refreshRoutes);

  document.getElementById("adm-provision-btn").addEventListener("click", async () => {
    try {
      const route_id = document.getElementById("adm-route-id").value.trim();
      const sender_key_id = document.getElementById("adm-sender-id").value.trim();
      const recipient_key_id = document.getElementById("adm-recip-id").value.trim();
      const admin_key_id = document.getElementById("adm-admin-id").value.trim();
      const expected_context = document.getElementById("adm-context").value;
      const res = await apiFetch("/api/v1/routes/provision", {
        method: "POST",
        body: JSON.stringify({ route_id, sender_key_id, recipient_key_id, admin_key_id, expected_context }),
      });
      document.getElementById("adm-deliver-route").value = route_id;
      document.getElementById("env-route-id").value = route_id;
      document.getElementById("adm-output").innerHTML = `<pre>${esc(JSON.stringify(res, null, 2))}</pre>`;
      await refreshRoutes();
    } catch (err) {
      showError(err.message);
    }
  });

  document.getElementById("adm-deliver-btn").addEventListener("click", async () => {
    try {
      const route_id = document.getElementById("adm-deliver-route").value.trim();
      const envelope_b64 = document.getElementById("env-b64").value.trim();
      const recipient_key_id = document.getElementById("env-recip-key-id").value.trim();
      const sender_key_id = document.getElementById("env-sender-key-id").value.trim();
      const res = await apiFetch("/api/v1/admit", {
        method: "POST",
        body: JSON.stringify({ route_id, envelope_b64, recipient_key_id, sender_key_id }),
      });
      document.getElementById("adm-output").innerHTML = `<pre>${esc(JSON.stringify(res, null, 2))}</pre>`;
    } catch (err) {
      showError(err.message);
    }
  });

  document.getElementById("adm-quarantine-btn").addEventListener("click", async () => {
    try {
      const route_id = document.getElementById("adm-deliver-route").value.trim();
      const q = route_id ? `?route_id=${encodeURIComponent(route_id)}` : "";
      const res = await apiFetch(`/api/v1/quarantine${q}`);
      document.getElementById("adm-output").innerHTML = `<pre>${esc(JSON.stringify(res, null, 2))}</pre>`;
    } catch (err) {
      showError(err.message);
    }
  });

  // Kill-switch: NO key material is sent. The server signs with its
  // registry-held admin key after admin-token authentication.
  document.getElementById("ks-trigger-btn").addEventListener("click", async () => {
    try {
      const route_id = document.getElementById("adm-deliver-route").value.trim();
      const retire_suite = document.getElementById("ks-suite").value;
      const reason = document.getElementById("ks-reason").value.trim() || "Emergency kill-switch";
      const res = await apiFetch("/api/v1/policy/killswitch", {
        method: "POST",
        body: JSON.stringify({ route_id, retire_suite, reason }),
      });
      document.getElementById("adm-output").innerHTML = `<pre>${esc(JSON.stringify(res, null, 2))}</pre>`;
      await refreshRoutes();
    } catch (err) {
      showError(err.message);
    }
  });

  document.getElementById("audit-verify-btn").addEventListener("click", async () => {
    try {
      const res = await apiFetch("/api/v1/audit/verify");
      const st = res.chain_status || {};
      const badge = st.valid
        ? `<span class="pill ok">CHAIN VALID · ${esc(st.total_events)} events · head_seq=${esc(st.head_seq)}</span>`
        : `<span class="pill bad">CHAIN INVALID · ${esc(st.error)}</span>`;
      document.getElementById("audit-output").innerHTML = `${badge}<pre>${esc(JSON.stringify(res, null, 2))}</pre>`;
    } catch (err) {
      showError(err.message);
    }
  });

  // 5. Queue Demo
  document.getElementById("run-queue-demo-btn").addEventListener("click", async () => {
    try {
      const res = await apiFetch("/api/v1/queue/demo", {
        method: "POST",
        body: JSON.stringify({}),
      });
      const invs = Object.entries(res.invariants_verified || {}).map(([k, v]) =>
        `<span class="pill ${v ? "ok" : "bad"}">${esc(k)}: ${v ? "PASS" : "FAIL"}</span>`
      ).join(" ");
      document.getElementById("queue-demo-output").innerHTML = `
        <div class="mt-12">${invs}</div>
        <pre>${esc(JSON.stringify(res, null, 2))}</pre>`;
    } catch (err) {
      showError(err.message);
    }
  });

  updateTokenUi();
  loadHealth();
})();
"""


# ---------------------------------------------------------------------------
# Console stylesheet — served from the same-origin route `/console.css`
# so the CSP can use `style-src 'self'` with no 'unsafe-inline'.
# ---------------------------------------------------------------------------

CONSOLE_CSS = """
:root {
  --bg: #0b0f17;
  --panel: #131a26;
  --panel-alt: #192233;
  --border: #263248;
  --text: #e6edf7;
  --muted: #93a4bd;
  --accent: #38bdf8;
  --accent-dim: #0c4a6e;
  --ok: #22c55e;
  --warn: #f59e0b;
  --bad: #ef4444;
  --crit: #dc2626;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: var(--sans);
  background: var(--bg);
  color: var(--text);
  line-height: 1.45;
}
.banner {
  background: #451a03;
  border-bottom: 2px solid var(--warn);
  color: #fef3c7;
  padding: 10px 20px;
  font-size: 12px;
  font-weight: 700;
  letter-spacing: 0.04em;
  text-align: center;
}
header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 14px 20px;
  background: var(--panel);
  border-bottom: 1px solid var(--border);
}
.brand h1 {
  margin: 0;
  font-size: 18px;
  display: flex;
  align-items: center;
  gap: 10px;
}
.brand p {
  margin: 2px 0 0;
  font-size: 12px;
  color: var(--muted);
}
.auth-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 600;
  border: 1px solid var(--border);
  background: var(--panel-alt);
}
.pill.ok { color: #86efac; border-color: #166534; background: #052e16; }
.pill.bad { color: #fca5a5; border-color: #991b1b; background: #450a0a; }
.pill.warn { color: #fde68a; border-color: #92400e; background: #451a03; }
nav.tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  padding: 10px 20px;
  background: #0e1420;
  border-bottom: 1px solid var(--border);
}
nav.tabs button {
  background: var(--panel);
  color: var(--muted);
  border: 1px solid var(--border);
  padding: 8px 14px;
  border-radius: 6px;
  cursor: pointer;
  font-size: 13px;
  font-weight: 600;
}
nav.tabs button.active {
  background: var(--accent-dim);
  color: #e0f2fe;
  border-color: var(--accent);
}
main {
  max-width: 1280px;
  margin: 0 auto;
  padding: 20px;
}
section.panel { display: none; }
section.panel.active { display: block; }
.card {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 16px;
  margin-bottom: 16px;
}
.card h2, .card h3 {
  margin: 0 0 10px;
  font-size: 15px;
  color: #f8fafc;
}
.grid-2 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
  gap: 16px;
}
.row {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: flex-end;
  margin-bottom: 10px;
}
label {
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: 12px;
  color: var(--muted);
  flex: 1 1 180px;
}
input, select, textarea {
  background: #090d14;
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 8px 10px;
  font-size: 13px;
  font-family: var(--mono);
  width: 100%;
}
textarea { min-height: 92px; resize: vertical; }
button.btn {
  background: var(--accent-dim);
  color: #e0f2fe;
  border: 1px solid var(--accent);
  border-radius: 6px;
  padding: 8px 14px;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
}
button.btn.secondary {
  background: var(--panel-alt);
  color: var(--text);
  border-color: var(--border);
}
button.btn.danger {
  background: #450a0a;
  color: #fecaca;
  border-color: var(--bad);
}
button.btn:disabled { opacity: 0.5; cursor: not-allowed; }
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}
th, td {
  text-align: left;
  padding: 8px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th { color: var(--muted); font-weight: 600; }
pre {
  background: #090d14;
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 10px;
  font-family: var(--mono);
  font-size: 12px;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-word;
  margin: 8px 0 0;
}
.sev {
  display: inline-block;
  padding: 2px 6px;
  border-radius: 4px;
  font-size: 11px;
  font-weight: 700;
  font-family: var(--mono);
}
.sev-CRITICAL { background: #7f1d1d; color: #fecaca; }
.sev-HIGH { background: #7c2d12; color: #fed7aa; }
.sev-MEDIUM { background: #78350f; color: #fde68a; }
.sev-LOW { background: #1e3a8a; color: #bfdbfe; }
.sev-INFO { background: #1e293b; color: #cbd5e1; }
.note-box {
  border-left: 3px solid var(--accent);
  background: #0c1729;
  padding: 10px 12px;
  font-size: 12px;
  color: #bae6fd;
  margin: 10px 0;
  border-radius: 0 6px 6px 0;
}
.error-box {
  border-left: 3px solid var(--bad);
  background: #2b0b0e;
  padding: 10px 12px;
  font-size: 12px;
  color: #fecaca;
  margin: 10px 0;
  border-radius: 0 6px 6px 0;
}
.score-big {
  font-size: 28px;
  font-weight: 800;
  font-family: var(--mono);
}

/* Utility classes instead of inline style="" attributes (CSP style-src 'self'). */
.hidden { display: none; }
.token-input { width: 200px; }
.muted-note { font-size: 12px; color: var(--muted); margin-top: 0; }
.muted-note-lg { font-size: 13px; color: var(--muted); margin-top: 0; }
.muted { color: var(--muted); }
.muted-sm { color: var(--muted); font-size: 12px; }
.label-narrow { max-width: 110px; }
hr.divider { border: 0; border-top: 1px solid var(--border); margin: 14px 0; }
.row.mt-8 { margin-top: 8px; }
.row.space-between { justify-content: space-between; align-items: center; }
.row.center { align-items: center; margin-top: 12px; }
h2.flush { margin: 0; }
.mt-12 { margin-top: 12px; }
.score-ok { color: var(--ok); }
.score-warn { color: var(--warn); }
.score-bad { color: var(--bad); }
"""


def render_console_css() -> str:
    """Return the console stylesheet served from the same-origin `/console.css` route."""
    return CONSOLE_CSS


def render_console_html(*, banner_note: str = DEFAULT_BANNER_NOTE) -> str:
    """Render the PQ-Sentinel Operations Console HTML page.

    The page loads its script from the same-origin route `/console.js`
    (CSP `script-src 'self'`); there is no inline script and no private-key
    material anywhere in the page or the script.
    """
    return _CONSOLE_TEMPLATE.replace("__BANNER_NOTE__", html.escape(banner_note, quote=True))


def render_console_js() -> str:
    """Return the console JavaScript served from the same-origin `/console.js` route.

    Contains no private key material.
    """
    return CONSOLE_JS
