"""Self-contained WCAG 2.2 AA dark enterprise console HTML matching design.md and apps/web/src/app/page.tsx."""

CONSOLE_HTML = """<!DOCTYPE html>
<html lang="en" class="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>IdentitySentinel — Hybrid Identity Security &amp; Governance Console</title>
  <style>
    :root {
      --bg: #0B1220;
      --surface: #142033;
      --text: #F1F5F9;
      --muted: #A7B6CA;
      --accent: #38BDF8;
      --critical: #F87171;
      --warning: #FBBF24;
      --success: #4ADE80;
    }
    * { box-sizing: border-box; }
    *:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: Inter, system-ui, -apple-system, sans-serif;
      display: flex;
      min-height: 100vh;
    }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
    aside {
      width: 264px;
      background: var(--surface);
      border-right: 1px solid rgba(167,182,202,0.2);
      padding: 16px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      flex-shrink: 0;
    }
    main { flex: 1; padding: 24px; overflow-y: auto; }
    .nav-btn {
      width: 100%;
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 8px 12px;
      margin-bottom: 4px;
      border-radius: 8px;
      border: 1px solid transparent;
      background: transparent;
      color: var(--muted);
      font-size: 13px;
      font-weight: 500;
      cursor: pointer;
      text-align: left;
    }
    .nav-btn:hover { background: rgba(11,18,32,0.6); color: var(--text); }
    .nav-btn.active {
      background: rgba(56,189,248,0.15);
      color: var(--accent);
      border-color: rgba(56,189,248,0.4);
    }
    .card {
      background: var(--surface);
      border: 1px solid rgba(167,182,202,0.2);
      border-radius: 8px;
      padding: 16px;
      margin-bottom: 16px;
    }
    .subcard {
      background: var(--bg);
      border: 1px solid rgba(167,182,202,0.18);
      border-radius: 8px;
      padding: 12px;
      margin-bottom: 8px;
    }
    .grid-4 {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 16px;
      margin-bottom: 16px;
    }
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      padding: 2px 8px;
      border-radius: 6px;
      font-size: 11px;
      font-weight: 700;
    }
    .badge-crit { background: rgba(248,113,113,0.15); color: var(--critical); border: 1px solid rgba(248,113,113,0.4); }
    .badge-warn { background: rgba(251,191,36,0.15); color: var(--warning); border: 1px solid rgba(251,191,36,0.4); }
    .badge-ok { background: rgba(74,222,128,0.15); color: var(--success); border: 1px solid rgba(74,222,128,0.4); }
    .btn {
      background: var(--accent);
      color: var(--bg);
      border: none;
      border-radius: 8px;
      padding: 8px 14px;
      font-size: 12px;
      font-weight: 700;
      cursor: pointer;
    }
    .btn-outline {
      background: rgba(56,189,248,0.15);
      color: var(--accent);
      border: 1px solid var(--accent);
      border-radius: 6px;
      padding: 6px 10px;
      font-size: 11px;
      font-weight: 600;
      cursor: pointer;
    }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid rgba(167,182,202,0.15); }
    th { background: var(--bg); color: var(--muted); text-transform: uppercase; font-size: 11px; }
    select, input[type="search"] {
      background: var(--surface);
      color: var(--text);
      border: 1px solid rgba(167,182,202,0.35);
      border-radius: 6px;
      padding: 6px 10px;
      font-size: 12px;
    }
    pre {
      background: var(--bg);
      padding: 12px;
      border-radius: 8px;
      overflow-x: auto;
      font-size: 11px;
      margin: 0;
    }
  </style>
</head>
<body>
  <aside aria-label="Primary Module Navigation">
    <div>
      <div style="margin-bottom:20px;">
        <div style="display:flex;align-items:center;gap:8px;font-weight:700;font-size:16px;">
          <span style="width:10px;height:10px;border-radius:50%;background:var(--accent);display:inline-block;"></span>
          IdentitySentinel
        </div>
        <div style="font-size:11px;color:var(--muted);margin-top:4px;">
          Hybrid Identity Security &amp; Governance Lab Console
        </div>
      </div>
      <nav id="nav-list"></nav>
    </div>

    <div class="subcard" style="font-size:11px;">
      <div style="color:var(--accent);font-weight:700;margin-bottom:6px;">ACTIVE OIDC PERSONA &amp; ACTOR</div>
      <label style="display:block;color:var(--muted);margin-bottom:6px;">
        RBAC Role
        <select id="persona-select" style="width:100%;margin-top:4px;">
          <option value="administrator">administrator</option>
          <option value="security_analyst">security_analyst</option>
          <option value="identity_engineer">identity_engineer</option>
          <option value="access_owner">access_owner</option>
          <option value="auditor">auditor</option>
        </select>
      </label>
      <label style="display:block;color:var(--muted);">
        Actor Principal (SoD Check)
        <select id="actor-select" class="mono" style="width:100%;margin-top:4px;">
          <option value="usr-secops-01">usr-secops-01 (Requester)</option>
          <option value="usr-owner-02">usr-owner-02 (Approver 1)</option>
          <option value="usr-owner-03">usr-owner-03 (Approver 2)</option>
        </select>
      </label>
    </div>
  </aside>

  <main>
    <header style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:16px;">
      <div>
        <div style="font-size:11px;color:var(--muted);">Console / <span id="crumb-title" style="color:var(--accent);">Overview</span></div>
        <h1 id="screen-title" style="font-size:20px;margin:4px 0 0 0;">Overview</h1>
      </div>
      <div style="display:flex;align-items:center;gap:12px;">
        <label style="font-size:12px;color:var(--muted);">
          Provider Scope:
          <select id="provider-select">
            <option value="all">All Providers (AD, Entra, AWS, ICS)</option>
            <option value="ad">Active Directory (LDAPS)</option>
            <option value="entra">Microsoft Entra ID (Graph)</option>
            <option value="aws">AWS IAM &amp; STS</option>
            <option value="ics">Simulated ICS / OT</option>
          </select>
        </label>
        <a href="/docs" class="btn-outline" style="text-decoration:none;">OpenAPI /docs</a>
      </div>
    </header>

    <div id="provenance-banner" class="card" style="padding:10px 16px;border-color:rgba(56,189,248,0.35);font-size:12px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
      <div>
        <strong style="color:var(--accent);">DATA SOURCE PROVENANCE:</strong>
        <span class="mono" style="background:var(--bg);padding:2px 8px;border-radius:4px;margin-left:6px;">SYNTHETIC FIXTURE (SAFE DEFAULT)</span>
      </div>
      <div class="mono">
        <span class="badge badge-ok">[OK] READ-ONLY DEFAULT: ACTIVE</span>
        <span id="lab-exec-badge" class="badge badge-warn" style="margin-left:6px;">[?] LAB_EXECUTION_ENABLED: false</span>
      </div>
    </div>

    <div id="alert-box" style="display:none;" class="card"></div>
    <div id="screen-content">Loading tenant-scoped identity security telemetry...</div>
  </main>

  <script>
    const SCREENS = [
      { id: "Overview", ref: "M01-M12" },
      { id: "Inventory", ref: "M01" },
      { id: "Identity graph", ref: "M02" },
      { id: "PAM", ref: "M03" },
      { id: "IGA", ref: "M04" },
      { id: "Conditional Access", ref: "M05/M08" },
      { id: "ITDR", ref: "M06/M12" },
      { id: "Zero Trust", ref: "M07" },
      { id: "Remediation", ref: "M09" },
      { id: "Integrations", ref: "M08/M10" },
      { id: "Reports", ref: "M10" },
      { id: "Audit", ref: "FND-03" },
      { id: "Settings", ref: "M11" }
    ];

    let activeScreen = "Overview";
    let authToken = null;
    let state = {};

    function badgeHtml(val) {
      const s = String(val || "INFO").toUpperCase();
      if (["CRITICAL", "FAIL", "DENY", "REJECTED", "TAMPERED"].includes(s)) {
        return `<span class="badge badge-crit">[!] ${s}</span>`;
      }
      if (["HIGH", "MEDIUM", "WARNING", "UNKNOWN", "PENDING", "REQUESTED", "REVIEWED", "PREVIEWED"].includes(s)) {
        return `<span class="badge badge-warn">[?] ${s}</span>`;
      }
      return `<span class="badge badge-ok">[OK] ${s}</span>`;
    }

    function showBanner(msg, isError = false) {
      const box = document.getElementById("alert-box");
      box.style.display = "block";
      box.style.borderColor = isError ? "var(--critical)" : "var(--accent)";
      box.style.color = isError ? "var(--critical)" : "var(--accent)";
      box.innerHTML = `<strong>${isError ? "Security / Policy Gate:" : "Action Verified:"}</strong> ${msg}`;
    }

    async function api(path, opts = {}) {
      const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
      if (authToken) headers["Authorization"] = `Bearer ${authToken}`;
      const res = await fetch(path, { ...opts, headers });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      return data;
    }

    async function refreshData() {
      try {
        const persona = document.getElementById("persona-select").value;
        const actor = document.getElementById("actor-select").value;
        const prov = document.getElementById("provider-select").value;
        const tok = await api("/api/v1/auth/dev-token", {
          method: "POST",
          body: JSON.stringify({ user_id: actor, persona })
        });
        authToken = tok.access_token;
        const q = prov !== "all" ? `?provider=${prov}` : "";

        const [overview, identities, graph, findings, incidents, connectors, reports, settings] = await Promise.all([
          api(`/api/v1/overview${q}`),
          api(`/api/v1/identities${q}`),
          api("/api/v1/graph"),
          api(`/api/v1/findings${q}`),
          api("/api/v1/incidents"),
          api("/api/v1/connectors"),
          api("/api/v1/reports"),
          api("/api/v1/settings")
        ]);
        const access = await api("/api/v1/access-requests").catch(() => ({ requests: [], grants: [] }));
        const reviews = await api("/api/v1/reviews").catch(() => ({ campaigns: [], items: [], lifecycle_simulations: [] }));
        const remediations = await api("/api/v1/remediations").catch(() => ({ items: [] }));
        const audit = await api("/api/v1/audit").catch(() => ({ items: [], chain_integrity: null }));

        state = { overview, identities, graph, findings, incidents, connectors, reports, settings, access, reviews, remediations, audit };
        renderScreen();
      } catch (err) {
        showBanner(err.message, true);
      }
    }

    function renderNav() {
      const nav = document.getElementById("nav-list");
      nav.innerHTML = SCREENS.map(s => `
        <button class="nav-btn ${activeScreen === s.id ? "active" : ""}" onclick="switchScreen('${s.id}')">
          <span>${s.id}</span>
          <span class="mono" style="font-size:10px;opacity:0.75;">${s.ref}</span>
        </button>
      `).join("");
    }

    window.switchScreen = function(id) {
      activeScreen = id;
      document.getElementById("crumb-title").textContent = id;
      document.getElementById("screen-title").textContent = id;
      renderNav();
      renderScreen();
    };

    window.proposePam = async function() {
      try {
        const firstId = state.identities.items[0];
        const res = await api("/api/v1/access-requests", {
          method: "POST",
          body: JSON.stringify({
            target_identity_id: firstId.id,
            entitlement_id: "S-1-5-21-384920192-512",
            entitlement_name: "Domain Admins (Time-Bound 60m)",
            justification: "Authorised lab GPO audit & snapshot verification",
            ticket_ref: "LAB-CHG-2026-09",
            requested_duration_minutes: 60,
            current_entitlements: ["SG-Finance-AP-Approvers"]
          })
        });
        showBanner(`PAM request ${res.id} created in state '${res.state}'. Switch Actor in sidebar to test independent dual approval.`);
        await refreshData();
      } catch (e) { showBanner(e.message, true); }
    };

    window.approvePam = async function(reqId) {
      try {
        const actor = document.getElementById("actor-select").value;
        const res = await api(`/api/v1/access-requests/${reqId}/decisions`, {
          method: "POST",
          body: JSON.stringify({ decision: "approved", comment: `Independent approval by ${actor}` })
        });
        showBanner(`PAM request ${reqId} transitioned to '${res.state}' (${res.approvals_received}/${res.approvals_required} approvals).`);
        await refreshData();
      } catch (e) { showBanner(e.message, true); }
    };

    window.simulateLeaver = async function() {
      try {
        const res = await api("/api/v1/reviews/jml-simulate", {
          method: "POST",
          body: JSON.stringify({
            workflow_type: "leaver",
            identity_id: "S-1-5-21-384920192-1004",
            identity_display: "Former Contractor 09 (Dormant)",
            current_department: "External Vendors",
            current_entitlements: ["SG-Contractor-VPN", "SG-FileShare-Read"]
          })
        });
        showBanner(`Simulated Leaver complete (Evidence ID: ${res.evidence_id}). Live account modified: ${res.live_account_modified}.`);
        await refreshData();
      } catch (e) { showBanner(e.message, true); }
    };

    window.evalZeroTrust = async function(omitDevice) {
      try {
        const signals = {
          mfa_verified: true,
          phishing_resistant_mfa: true,
          session_risk_level: "low",
          network_zone: "paw_management_vlan",
          approved_maintenance_window: true
        };
        if (!omitDevice) signals.device_compliant = true;
        const res = await api("/api/v1/policies/evaluate", {
          method: "POST",
          body: JSON.stringify({
            identity_id: "adm.marcus.vance@identitysentinel.test",
            identity_tier: "Tier0",
            resource: "ldaps://dc01.identitysentinel.test",
            action: "directory_admin_bind",
            signals
          })
        });
        showBanner(`Zero Trust Decision: ${res.outcome} (Access Permitted: ${res.access_permitted}) — ${res.rationale.join(" ")}`, !res.access_permitted);
      } catch (e) { showBanner(e.message, true); }
    };

    window.proposeRemediation = async function() {
      try {
        const res = await api("/api/v1/remediations", {
          method: "POST",
          body: JSON.stringify({
            title: "Revoke unauthorized Domain Admins membership for elena.rostova",
            provider: "ad",
            domain: "enterprise",
            target_host: "dc01.identitysentinel.test",
            target_identity_id: "elena.rostova@identitysentinel.test",
            action_type: "remove_group_member",
            evidence_id: "ad-ev-4728-priv-add-01"
          })
        });
        showBanner(`Remediation proposal ${res.id} created with dry-run impact preview (state: ${res.state}).`);
        await refreshData();
      } catch (e) { showBanner(e.message, true); }
    };

    window.approveRemediation = async function(id) {
      try {
        const res = await api(`/api/v1/remediations/${id}/approve`, {
          method: "POST",
          body: JSON.stringify({ comment: "Independent owner approval", plant_supervisor_signoff: true })
        });
        showBanner(`Remediation ${id} independently approved (state: ${res.state}).`);
        await refreshData();
      } catch (e) { showBanner(e.message, true); }
    };

    window.executeRemediation = async function(id, dryRun) {
      try {
        const res = await api(`/api/v1/remediations/${id}/execute`, {
          method: "POST",
          body: JSON.stringify({ dry_run: dryRun })
        });
        showBanner(`Remediation ${id} executed in '${res.execution_mode}' mode (Outcome: ${res.outcome}, Live Modified: ${res.live_system_modified}).`);
        await refreshData();
      } catch (e) { showBanner(e.message, true); }
    };

    function renderScreen() {
      const container = document.getElementById("screen-content");
      if (!state.overview) return;
      const ov = state.overview;

      if (activeScreen === "Overview") {
        container.innerHTML = `
          <div class="grid-4">
            <div class="card">
              <div style="font-size:12px;color:var(--muted);">Total Discovered Identities</div>
              <div style="font-size:28px;font-weight:700;margin-top:4px;">${ov.counts.total_identities}</div>
              <div style="font-size:12px;color:var(--accent);margin-top:4px;">Tier-0: ${ov.counts.tier0_identities} | OT/ICS: ${ov.counts.ot_ics_identities}</div>
            </div>
            <div class="card">
              <div style="font-size:12px;color:var(--muted);">Privileged Exposure</div>
              <div style="font-size:28px;font-weight:700;color:var(--warning);margin-top:4px;">${ov.counts.privileged_identities}</div>
              <div style="font-size:12px;color:var(--muted);margin-top:4px;">High Risk (&ge;70): ${ov.counts.high_risk_identities}</div>
            </div>
            <div class="card">
              <div style="font-size:12px;color:var(--muted);">Open ITDR &amp; ICS Incidents</div>
              <div style="font-size:28px;font-weight:700;color:var(--critical);margin-top:4px;">${ov.counts.open_incidents}</div>
              <div style="font-size:12px;color:var(--critical);margin-top:4px;">Critical Severity: ${ov.counts.critical_incidents}</div>
            </div>
            <div class="card">
              <div style="font-size:12px;color:var(--muted);">IGA Review Completion</div>
              <div style="font-size:28px;font-weight:700;color:var(--success);margin-top:4px;">${ov.counts.review_items_completed} / ${ov.counts.review_items_total}</div>
              <div style="font-size:12px;color:var(--warning);margin-top:4px;">Overdue Items: ${ov.counts.review_items_overdue}</div>
            </div>
          </div>
          <div class="card">
            <h3 style="margin-top:0;color:var(--accent);font-size:14px;">Posture &amp; Conditional Access Evaluation Summary (Missing Permissions = UNKNOWN, Never PASS)</h3>
            <div class="grid-4" style="margin-bottom:0;">
              <div class="subcard"><strong>PASS:</strong> <span style="color:var(--success);font-size:18px;font-weight:700;">${ov.posture_summary.PASS}</span></div>
              <div class="subcard"><strong>FAIL:</strong> <span style="color:var(--critical);font-size:18px;font-weight:700;">${ov.posture_summary.FAIL}</span></div>
              <div class="subcard"><strong>UNKNOWN:</strong> <span style="color:var(--warning);font-size:18px;font-weight:700;">${ov.posture_summary.UNKNOWN}</span></div>
              <div class="subcard"><strong>ERROR:</strong> <span style="color:var(--muted);font-size:18px;font-weight:700;">${ov.posture_summary.ERROR}</span></div>
            </div>
          </div>
          <div class="card">
            <h3 style="margin-top:0;color:var(--accent);font-size:14px;">Read-Only Connector Freshness &amp; Capability Status</h3>
            ${ov.connectors.map(c => `
              <div class="subcard" style="display:flex;justify-content:space-between;align-items:center;">
                <div>
                  <strong>${c.name}</strong>
                  <div class="mono" style="font-size:11px;color:var(--muted);">Provider: ${c.provider} | Mode: ${c.source_mode} | Licence: ${c.licence_tier}</div>
                </div>
                ${badgeHtml(c.last_sync_status)}
              </div>
            `).join("")}
          </div>
        `;
      } else if (activeScreen === "Inventory") {
        container.innerHTML = `
          <div class="card" style="padding:0;overflow-x:auto;">
            <table>
              <thead>
                <tr>
                  <th>Display / Principal Name</th>
                  <th>Provider &amp; Provenance</th>
                  <th>Type / Tier</th>
                  <th>MFA Evidence</th>
                  <th>Risk Score</th>
                  <th>Unknown Factors</th>
                </tr>
              </thead>
              <tbody>
                ${state.identities.items.map(i => `
                  <tr>
                    <td><strong>${i.display_name}</strong><div class="mono" style="color:var(--muted);font-size:11px;">${i.principal_name}</div></td>
                    <td class="mono"><span style="color:var(--accent);text-transform:uppercase;">${i.provider}</span> (${i.source_mode})</td>
                    <td class="mono">${i.identity_type} / ${i.tier}</td>
                    <td>${i.mfa_enrolled === null ? badgeHtml("UNKNOWN") : (i.mfa_enrolled ? badgeHtml("PASS") : badgeHtml("FAIL"))}</td>
                    <td class="mono" style="font-weight:700;color:${i.risk_score >= 70 ? "var(--critical)" : "var(--success)"};">${i.risk_score} / 100</td>
                    <td class="mono" style="font-size:11px;color:var(--warning);">${(i.unknown_factors || []).join(", ") || "None"}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        `;
      } else if (activeScreen === "Identity graph") {
        const g = state.graph;
        container.innerHTML = `
          <div class="card">
            <h3 style="margin-top:0;color:var(--accent);font-size:14px;">Cycle-Safe BFS Inherited Privilege Paths (Nodes: ${g.node_count} | Edges: ${g.edge_count} | Cycles Terminated: ${g.cycles_safely_terminated})</h3>
            ${g.privilege_paths.map((p, idx) => `
              <div class="subcard" style="border-color:rgba(248,113,113,0.4);">
                <div style="color:var(--critical);font-weight:700;margin-bottom:6px;">Privilege Path #${idx + 1}: ${p.start_node_id} &rarr; ${p.target_label} (${p.hop_count} hop(s))</div>
                <div class="mono" style="font-size:11px;color:var(--muted);">
                  ${p.hops.map(h => `<div>${h.source_label} --[${h.edge_type}]--> <span style="color:var(--accent);">${h.target_label}</span> (Evidence: ${h.evidence_id.slice(0,8)} | ${h.explanation})</div>`).join("")}
                </div>
              </div>
            `).join("")}
          </div>
          <div class="card" style="padding:0;overflow-x:auto;">
            <table>
              <thead><tr><th>Source Principal</th><th>Edge Type</th><th>Target Entitlement</th><th>Privileged</th><th>Evidence ID</th></tr></thead>
              <tbody>
                ${g.edges.map(e => `
                  <tr>
                    <td class="mono">${e.source_label}</td>
                    <td class="mono" style="color:var(--accent);">${e.edge_type}</td>
                    <td class="mono">${e.target_label}</td>
                    <td>${badgeHtml(e.is_privileged_path ? "CRITICAL" : "INFO")}</td>
                    <td class="mono">${e.evidence_id.slice(0,12)}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        `;
      } else if (activeScreen === "PAM") {
        container.innerHTML = `
          <div class="card" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;">
            <div>
              <h3 style="margin:0;color:var(--accent);font-size:14px;">Time-Limited Privileged Access Requests &amp; Dual Approval Queue</h3>
              <div style="font-size:12px;color:var(--muted);margin-top:4px;">Self-approval is blocked (403); two distinct approvers required.</div>
            </div>
            <button class="btn" onclick="proposePam()">+ Propose Time-Limited Tier-0 Grant (60m)</button>
          </div>
          <div class="card">
            ${state.access.requests.length === 0 ? `<div style="color:var(--muted);font-size:12px;">No PAM requests yet. Click above to propose a time-limited Tier-0 request.</div>` :
              state.access.requests.map(r => `
                <div class="subcard" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
                  <div>
                    <strong>${r.entitlement_name} (Ticket: ${r.ticket_ref})</strong>
                    <div class="mono" style="font-size:11px;color:var(--muted);">Requester: ${r.requester_id} | State: ${r.state} | Approvals: ${r.approvals_received}/${r.approvals_required}</div>
                  </div>
                  <button class="btn-outline" onclick="approvePam('${r.id}')">Approve Independently</button>
                </div>
              `).join("")}
          </div>
        `;
      } else if (activeScreen === "IGA") {
        container.innerHTML = `
          <div class="card" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;">
            <div>
              <h3 style="margin:0;color:var(--accent);font-size:14px;">Access Certification Campaigns &amp; Non-Destructive JML Simulator</h3>
              <div style="font-size:12px;color:var(--muted);margin-top:4px;">Simulated Joiner/Mover/Leaver workflows produce evidence without altering live accounts.</div>
            </div>
            <button class="btn" onclick="simulateLeaver()">Run Simulated Leaver Offboarding (Dormant Contractor 09)</button>
          </div>
          <div class="card">
            ${state.reviews.items.map(i => `
              <div class="subcard" style="display:flex;justify-content:space-between;align-items:center;">
                <div>
                  <strong>${i.identity_display} &rarr; ${i.entitlement_name}</strong>
                  <div class="mono" style="font-size:11px;color:var(--muted);">Owner: ${i.owner_id} | Overdue: ${i.is_overdue}</div>
                </div>
                ${badgeHtml(i.decision)}
              </div>
            `).join("")}
          </div>
        `;
      } else if (activeScreen === "Conditional Access") {
        container.innerHTML = `
          <div class="card">
            <h3 style="margin-top:0;color:var(--accent);font-size:14px;">Versioned Posture &amp; Conditional Access Findings (${state.findings.total})</h3>
            ${state.findings.items.map(f => `
              <div class="subcard" style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px;">
                <div>
                  <strong>[${f.rule_id} v${f.rule_version}] ${f.rule_name} &mdash; <span style="color:var(--accent);">${f.target_display}</span></strong>
                  <div style="font-size:12px;color:var(--muted);margin-top:4px;">${f.rationale}</div>
                  <div class="mono" style="font-size:11px;color:var(--accent);margin-top:4px;">Remediation: ${f.remediation_hint}</div>
                </div>
                ${badgeHtml(f.status)}
              </div>
            `).join("")}
          </div>
        `;
      } else if (activeScreen === "ITDR") {
        container.innerHTML = state.incidents.items.map(inc => `
          <div class="card">
            <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
              <strong>[${inc.rule_id}] ${inc.title}</strong>
              <div>
                <span class="mono" style="font-size:11px;background:var(--bg);padding:3px 8px;border-radius:4px;color:var(--accent);margin-right:6px;">${inc.mitre_framework}: ${inc.mitre_technique_id}</span>
                ${badgeHtml(inc.severity)}
              </div>
            </div>
            <div class="mono" style="font-size:11px;color:var(--muted);margin-bottom:8px;">Actor: ${inc.actor_id} | Target: ${inc.target_id} | Domain: ${inc.domain}</div>
            <div class="subcard" style="font-size:12px;">
              <div style="color:var(--success);font-weight:700;">Observed Telemetry Facts:</div>
              <ul style="margin:4px 0 8px 0;">${inc.observed_facts.map(f => `<li>${f}</li>`).join("")}</ul>
              <div style="color:var(--warning);font-weight:700;">Analytical Inference &amp; Operational Safety Assessment:</div>
              <div style="color:var(--muted);margin-top:2px;">${inc.inferred_assessment}</div>
            </div>
          </div>
        `).join("");
      } else if (activeScreen === "Zero Trust") {
        container.innerHTML = `
          <div class="card">
            <h3 style="margin-top:0;color:var(--accent);font-size:14px;">Deny-by-Default Zero Trust Decision Simulator (Policy v2.1.0)</h3>
            <p style="font-size:12px;color:var(--muted);">Missing required telemetry signals never default to ALLOW; they yield explicit UNKNOWN with access denied.</p>
            <div style="display:flex;gap:12px;flex-wrap:wrap;">
              <button class="btn" onclick="evalZeroTrust(false)">Simulate Verified Tier-0 PAW + FIDO2 Context (ALLOW)</button>
              <button class="btn-outline" onclick="evalZeroTrust(true)">Simulate Missing Device Compliance Signal (UNKNOWN / DENY)</button>
            </div>
          </div>
        `;
      } else if (activeScreen === "Remediation") {
        container.innerHTML = `
          <div class="card" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;">
            <div>
              <h3 style="margin:0;color:var(--accent);font-size:14px;">Controlled Remediation &amp; Disabled-by-Default Lab Executor</h3>
              <div style="font-size:12px;color:var(--muted);margin-top:4px;">Live writes blocked unless LAB_EXECUTION_ENABLED=true, target allowlisted, independently approved, and evidence fresh.</div>
            </div>
            <button class="btn" onclick="proposeRemediation()">+ Create Dry-Run Containment Proposal</button>
          </div>
          ${state.remediations.items.map(r => `
            <div class="card">
              <div style="display:flex;justify-content:space-between;align-items:center;">
                <strong>${r.title}</strong>
                ${badgeHtml(r.state)}
              </div>
              <div class="mono" style="font-size:11px;color:var(--muted);margin:6px 0;">Requester: ${r.requester_id} | Approver: ${r.approver_id || "PENDING_INDEPENDENT_OWNER"} | Target: ${r.target_host}</div>
              <div class="subcard mono" style="font-size:11px;">
                <div>Impact: ${r.impact_assessment}</div>
                <div style="color:var(--accent);margin-top:4px;">Rollback: ${r.rollback_plan}</div>
              </div>
              <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:8px;">
                <button class="btn-outline" onclick="approveRemediation('${r.id}')">1. Approve Independently</button>
                <button class="btn-outline" onclick="executeRemediation('${r.id}', true)">2. Execute Safe Dry-Run Verification</button>
                <button class="btn-outline" style="border-color:var(--critical);color:var(--critical);" onclick="executeRemediation('${r.id}', false)">3. Attempt Live Write (Blocked by Default)</button>
              </div>
            </div>
          `).join("")}
        `;
      } else if (activeScreen === "Integrations") {
        container.innerHTML = `
          <div class="card">
            <h3 style="margin-top:0;color:var(--accent);font-size:14px;">Splunk HEC Outbox Delivery Health</h3>
            <div class="mono" style="font-size:12px;">Delivered: ${state.connectors.splunk_hec_health.delivered} | Retrying: ${state.connectors.splunk_hec_health.retrying} | Dead-Letter Queue: ${state.connectors.splunk_hec_health.dead_letter}</div>
          </div>
          ${state.connectors.items.map(c => `
            <div class="card" style="display:flex;justify-content:space-between;align-items:center;">
              <div>
                <strong>${c.name}</strong>
                <div class="mono" style="font-size:11px;color:var(--muted);">Endpoint: ${c.endpoint_url} | Secret Ref: ${c.secret_ref}</div>
              </div>
              ${badgeHtml("READ_ONLY")}
            </div>
          `).join("")}
        `;
      } else if (activeScreen === "Reports") {
        container.innerHTML = `<div class="card"><h3 style="margin-top:0;color:var(--accent);font-size:14px;">Executive Summary &amp; Data Provenance Report</h3><pre class="mono">${JSON.stringify(state.reports.summary, null, 2)}</pre></div>`;
      } else if (activeScreen === "Audit") {
        const valid = state.audit.chain_integrity?.valid;
        container.innerHTML = `
          <div class="card">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
              <h3 style="margin:0;color:var(--accent);font-size:14px;">Append-Only SHA-256 Hash-Chained Audit Trail</h3>
              ${badgeHtml(valid ? "CHAIN_VALID" : "TAMPERED")}
            </div>
            ${state.audit.items.map(a => `
              <div class="subcard mono" style="font-size:11px;">
                <div>#${a.sequence_no} [${a.created_at}] Actor: ${a.actor_id} (${a.actor_role}) &rarr; <span style="color:var(--accent);">${a.action}</span> (${a.outcome})</div>
                <div style="color:var(--muted);font-size:10px;margin-top:2px;">prev_hash: ${a.prev_hash} | entry_hash: ${a.entry_hash}</div>
              </div>
            `).join("")}
          </div>
        `;
      } else if (activeScreen === "Settings") {
        container.innerHTML = `<div class="card"><h3 style="margin-top:0;color:var(--accent);font-size:14px;">Tenant Security Guardrails, Retention &amp; Kill Switch</h3><pre class="mono">${JSON.stringify(state.settings, null, 2)}</pre></div>`;
      }
    }

    document.getElementById("persona-select").addEventListener("change", refreshData);
    document.getElementById("actor-select").addEventListener("change", refreshData);
    document.getElementById("provider-select").addEventListener("change", refreshData);
    renderNav();
    refreshData();
  </script>
</body>
</html>
"""
