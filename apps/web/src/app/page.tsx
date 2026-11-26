"use client";

import React, { useCallback, useEffect, useState } from "react";
import { apiRequest, PersonaRole, switchPersonaToken } from "../lib/api";

type ScreenId =
  | "Overview"
  | "Inventory"
  | "Identity graph"
  | "PAM"
  | "IGA"
  | "Conditional Access"
  | "ITDR"
  | "Zero Trust"
  | "Remediation"
  | "Integrations"
  | "Reports"
  | "Audit"
  | "Settings";

const NAV_SCREENS: { id: ScreenId; label: string; moduleRef: string }[] = [
  { id: "Overview", label: "Overview", moduleRef: "M01-M12" },
  { id: "Inventory", label: "Inventory", moduleRef: "M01" },
  { id: "Identity graph", label: "Identity graph", moduleRef: "M02" },
  { id: "PAM", label: "PAM", moduleRef: "M03" },
  { id: "IGA", label: "IGA", moduleRef: "M04" },
  { id: "Conditional Access", label: "Conditional Access", moduleRef: "M05/M08" },
  { id: "ITDR", label: "ITDR & ICS", moduleRef: "M06/M12" },
  { id: "Zero Trust", label: "Zero Trust", moduleRef: "M07" },
  { id: "Remediation", label: "Remediation", moduleRef: "M09" },
  { id: "Integrations", label: "Integrations", moduleRef: "M08/M10" },
  { id: "Reports", label: "Reports", moduleRef: "M10" },
  { id: "Audit", label: "Audit", moduleRef: "FND-03" },
  { id: "Settings", label: "Settings", moduleRef: "M11" },
];

function SeverityBadge({ severity }: { severity: string }) {
  const s = (severity || "info").toLowerCase();
  if (s === "critical" || s === "fail" || s === "deny") {
    return (
      <span className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs font-semibold bg-[#F87171]/15 text-[#F87171] border border-[#F87171]/40">
        <span aria-hidden="true">[!]</span> {severity.toUpperCase()}
      </span>
    );
  }
  if (s === "high" || s === "medium" || s === "warning" || s === "unknown") {
    return (
      <span className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs font-semibold bg-[#FBBF24]/15 text-[#FBBF24] border border-[#FBBF24]/40">
        <span aria-hidden="true">[?]</span> {severity.toUpperCase()}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs font-semibold bg-[#4ADE80]/15 text-[#4ADE80] border border-[#4ADE80]/40">
      <span aria-hidden="true">[OK]</span> {severity.toUpperCase()}
    </span>
  );
}

function ProvenanceBanner({
  sourceModes,
  lastSync,
  labExecutionEnabled,
}: {
  sourceModes: string[];
  lastSync: string | null;
  labExecutionEnabled: boolean;
}) {
  return (
    <div
      role="status"
      aria-label="Data Provenance and Safety Status"
      className="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-lg bg-[#142033] px-4 py-2.5 border border-[#38BDF8]/30 text-xs"
    >
      <div className="flex flex-wrap items-center gap-3">
        <span className="font-semibold text-[#38BDF8]">
          DATA SOURCE PROVENANCE:
        </span>
        {sourceModes.map((m) => (
          <span
            key={m}
            className="rounded bg-[#0B1220] px-2 py-0.5 font-mono text-[#F1F5F9] border border-[#A7B6CA]/30"
          >
            {m === "synthetic_fixture"
              ? "SYNTHETIC FIXTURE (SAFE DEFAULT)"
              : "AUTHORISED ISOLATED LAB"}
          </span>
        ))}
        <span className="text-[#A7B6CA]">
          Last Sync:{" "}
          <span className="font-mono text-[#F1F5F9]">
            {lastSync || "Bootstrapped"}
          </span>
        </span>
      </div>
      <div className="flex items-center gap-2">
        <span className="rounded bg-[#0B1220] px-2 py-0.5 font-mono text-[#4ADE80] border border-[#4ADE80]/40">
          READ-ONLY DEFAULT: ACTIVE
        </span>
        <span
          className={`rounded px-2 py-0.5 font-mono border ${
            labExecutionEnabled
              ? "bg-[#F87171]/20 text-[#F87171] border-[#F87171]"
              : "bg-[#0B1220] text-[#A7B6CA] border-[#A7B6CA]/30"
          }`}
        >
          LAB_EXECUTION_ENABLED: {String(labExecutionEnabled)}
        </span>
      </div>
    </div>
  );
}

export default function IdentitySentinelConsole() {
  const [activeScreen, setActiveScreen] = useState<ScreenId>("Overview");
  const [persona, setPersona] = useState<PersonaRole>("administrator");
  const [actorId, setActorId] = useState<string>("usr-secops-01");
  const [providerFilter, setProviderFilter] = useState<string>("all");
  const [searchQuery, setSearchQuery] = useState<string>("");

  const [loading, setLoading] = useState<boolean>(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [actionBanner, setActionBanner] = useState<string | null>(null);

  // Live API State
  const [overview, setOverview] = useState<any>(null);
  const [identities, setIdentities] = useState<any[]>([]);
  const [selectedIdentity, setSelectedIdentity] = useState<any | null>(null);
  const [graphData, setGraphData] = useState<any>(null);
  const [findings, setFindings] = useState<any[]>([]);
  const [incidents, setIncidents] = useState<any[]>([]);
  const [accessData, setAccessData] = useState<any>({ requests: [], grants: [] });
  const [reviewsData, setReviewsData] = useState<any>({
    campaigns: [],
    items: [],
    lifecycle_simulations: [],
  });
  const [remediations, setRemediations] = useState<any>({ items: [] });
  const [connectors, setConnectors] = useState<any>({ items: [], splunk_hec_health: {} });
  const [reportsData, setReportsData] = useState<any>(null);
  const [auditData, setAuditData] = useState<any>({ items: [], chain_integrity: null });
  const [settingsData, setSettingsData] = useState<any>(null);

  // Zero Trust Simulator Form
  const [ztTier, setZtTier] = useState<string>("Tier0");
  const [ztMfa, setZtMfa] = useState<boolean>(true);
  const [ztPhishRes, setZtPhishRes] = useState<boolean>(true);
  const [ztDevice, setZtDevice] = useState<boolean>(true);
  const [ztOmitSignal, setZtOmitSignal] = useState<boolean>(false);
  const [ztDecision, setZtDecision] = useState<any>(null);

  const loadConsoleData = useCallback(
    async (role: PersonaRole, uid: string, prov: string) => {
      setLoading(true);
      setErrorMsg(null);
      try {
        await switchPersonaToken(role, uid);
        const provParam = prov !== "all" ? `?provider=${prov}` : "";
        const [
          ov,
          ids,
          gr,
          fnd,
          inc,
          conns,
          rep,
          st,
        ] = await Promise.all([
          apiRequest<any>(`/api/v1/overview${provParam}`),
          apiRequest<any>(`/api/v1/identities${provParam}`),
          apiRequest<any>("/api/v1/graph"),
          apiRequest<any>(`/api/v1/findings${provParam}`),
          apiRequest<any>("/api/v1/incidents"),
          apiRequest<any>("/api/v1/connectors"),
          apiRequest<any>("/api/v1/reports"),
          apiRequest<any>("/api/v1/settings"),
        ]);
        setOverview(ov);
        setIdentities(ids.items || []);
        setGraphData(gr);
        setFindings(fnd.items || []);
        setIncidents(inc.items || []);
        setConnectors(conns);
        setReportsData(rep);
        setSettingsData(st);

        // Optional persona-scoped endpoints
        const acc = await apiRequest<any>("/api/v1/access-requests").catch(() => ({
          requests: [],
          grants: [],
        }));
        const rev = await apiRequest<any>("/api/v1/reviews").catch(() => ({
          campaigns: [],
          items: [],
          lifecycle_simulations: [],
        }));
        const rem = await apiRequest<any>("/api/v1/remediations").catch(() => ({
          items: [],
        }));
        const aud = await apiRequest<any>("/api/v1/audit").catch(() => ({
          items: [],
          chain_integrity: null,
        }));
        setAccessData(acc);
        setReviewsData(rev);
        setRemediations(rem);
        setAuditData(aud);
      } catch (err: any) {
        setErrorMsg(err.message || "Failed to load API data");
      } finally {
        setLoading(false);
      }
    },
    []
  );

  useEffect(() => {
    loadConsoleData(persona, actorId, providerFilter);
  }, [persona, actorId, providerFilter, loadConsoleData]);

  async function handleRunZeroTrustEval() {
    try {
      const signals: Record<string, any> = {
        mfa_verified: ztMfa,
        phishing_resistant_mfa: ztPhishRes,
        session_risk_level: "low",
        network_zone: "paw_management_vlan",
        approved_maintenance_window: true,
      };
      if (!ztOmitSignal) {
        signals["device_compliant"] = ztDevice;
      }
      const res = await apiRequest<any>("/api/v1/policies/evaluate", {
        method: "POST",
        body: JSON.stringify({
          identity_id: "adm.marcus.vance@identitysentinel.test",
          identity_tier: ztTier,
          resource: "ldaps://dc01.identitysentinel.test",
          action: "directory_admin_bind",
          signals,
        }),
      });
      setZtDecision(res);
    } catch (err: any) {
      setErrorMsg(err.message);
    }
  }

  async function handleCreatePamRequest() {
    try {
      const target = identities[0];
      if (!target) return;
      const res = await apiRequest<any>("/api/v1/access-requests", {
        method: "POST",
        body: JSON.stringify({
          target_identity_id: target.id,
          entitlement_id: "S-1-5-21-384920192-512",
          entitlement_name: "Domain Admins (Time-Bound 60m)",
          justification: "Authorized lab GPO audit and Tier-0 snapshot verification",
          ticket_ref: "LAB-CHG-2026-09",
          requested_duration_minutes: 60,
          current_entitlements: ["SG-Finance-AP-Approvers"],
        }),
      });
      setActionBanner(
        `PAM Request created (${res.id}) in state '${res.state}'. Switch persona/actor to test independent dual approval.`
      );
      await loadConsoleData(persona, actorId, providerFilter);
    } catch (err: any) {
      setErrorMsg(err.message);
    }
  }

  async function handleApprovePamRequest(reqId: string) {
    try {
      const res = await apiRequest<any>(
        `/api/v1/access-requests/${reqId}/decisions`,
        {
          method: "POST",
          body: JSON.stringify({
            decision: "approved",
            comment: `Independent approval by ${actorId} (${persona})`,
          }),
        }
      );
      setActionBanner(
        `PAM Request ${reqId} transitioned to '${res.state}' (${res.approvals_received}/${res.approvals_required} approvals).`
      );
      await loadConsoleData(persona, actorId, providerFilter);
    } catch (err: any) {
      setErrorMsg(err.message);
    }
  }

  async function handleSimulateLeaver() {
    try {
      const res = await apiRequest<any>("/api/v1/reviews/jml-simulate", {
        method: "POST",
        body: JSON.stringify({
          workflow_type: "leaver",
          identity_id: "S-1-5-21-384920192-1004",
          identity_display: "Former Contractor 09 (Dormant)",
          current_department: "External Vendors",
          current_entitlements: ["SG-Contractor-VPN", "SG-FileShare-Read"],
        }),
      });
      setActionBanner(
        `Simulated Leaver workflow complete (Evidence ID: ${res.evidence_id}). Live account modified: ${String(
          res.live_account_modified
        )}.`
      );
      await loadConsoleData(persona, actorId, providerFilter);
    } catch (err: any) {
      setErrorMsg(err.message);
    }
  }

  async function handleCreateRemediationProposal() {
    try {
      const res = await apiRequest<any>("/api/v1/remediations", {
        method: "POST",
        body: JSON.stringify({
          title: "Revoke unauthorized Domain Admins membership for elena.rostova",
          provider: "ad",
          domain: "enterprise",
          target_host: "dc01.identitysentinel.test",
          target_identity_id: "elena.rostova@identitysentinel.test",
          action_type: "remove_group_member",
          evidence_id: "ad-ev-4728-priv-add-01",
        }),
      });
      setActionBanner(
        `Remediation proposal ${res.id} created with dry-run impact preview (state: ${res.state}).`
      );
      await loadConsoleData(persona, actorId, providerFilter);
    } catch (err: any) {
      setErrorMsg(err.message);
    }
  }

  async function handleApproveRemediation(remId: string) {
    try {
      const res = await apiRequest<any>(`/api/v1/remediations/${remId}/approve`, {
        method: "POST",
        body: JSON.stringify({
          comment: `Independent approval by ${actorId}`,
          plant_supervisor_signoff: true,
        }),
      });
      setActionBanner(`Remediation ${remId} independently approved (state: ${res.state}).`);
      await loadConsoleData(persona, actorId, providerFilter);
    } catch (err: any) {
      setErrorMsg(err.message);
    }
  }

  async function handleExecuteRemediation(remId: string, dryRun: boolean) {
    try {
      const res = await apiRequest<any>(`/api/v1/remediations/${remId}/execute`, {
        method: "POST",
        body: JSON.stringify({ dry_run: dryRun }),
      });
      setActionBanner(
        `Remediation ${remId} executed in '${res.execution_mode}' mode (Outcome: ${res.outcome}).`
      );
      await loadConsoleData(persona, actorId, providerFilter);
    } catch (err: any) {
      setErrorMsg(err.message);
    }
  }

  const filteredIdentities = identities.filter((i) => {
    if (!searchQuery) return true;
    const q = searchQuery.toLowerCase();
    return (
      i.principal_name.toLowerCase().includes(q) ||
      i.display_name.toLowerCase().includes(q) ||
      i.external_id.toLowerCase().includes(q)
    );
  });

  return (
    <div className="flex min-h-screen flex-col md:flex-row bg-[#0B1220] text-[#F1F5F9]">
      {/* Responsive Left Sidebar */}
      <aside
        aria-label="Primary Module Navigation"
        className="w-full md:w-64 shrink-0 bg-[#142033] border-b md:border-b-0 md:border-r border-[#A7B6CA]/20 p-4 flex flex-col justify-between"
      >
        <div>
          <div className="mb-6">
            <h1 className="text-lg font-bold tracking-tight text-[#F1F5F9] flex items-center gap-2">
              <span className="inline-block h-3 w-3 rounded-full bg-[#38BDF8]" />
              IdentitySentinel
            </h1>
            <p className="text-xs text-[#A7B6CA] mt-1">
              Hybrid Identity Security &amp; Governance Lab Console
            </p>
          </div>

          <nav className="space-y-1">
            {NAV_SCREENS.map((s) => {
              const active = activeScreen === s.id;
              return (
                <button
                  key={s.id}
                  onClick={() => setActiveScreen(s.id)}
                  aria-current={active ? "page" : undefined}
                  className={`w-full flex items-center justify-between rounded-lg px-3 py-2 text-left text-sm font-medium transition ${
                    active
                      ? "bg-[#38BDF8]/15 text-[#38BDF8] border border-[#38BDF8]/40"
                      : "text-[#A7B6CA] hover:bg-[#0B1220]/60 hover:text-[#F1F5F9]"
                  }`}
                >
                  <span>{s.label}</span>
                  <span className="font-mono text-[10px] opacity-75">
                    {s.moduleRef}
                  </span>
                </button>
              );
            })}
          </nav>
        </div>

        {/* Persona & SoD Actor Switcher for Testing Separation of Duties */}
        <div className="mt-6 rounded-lg bg-[#0B1220] p-3 border border-[#A7B6CA]/20 text-xs space-y-2">
          <div className="font-semibold text-[#38BDF8]">
            ACTIVE OIDC PERSONA &amp; ACTOR
          </div>
          <label className="block text-[#A7B6CA]">
            RBAC Role
            <select
              aria-label="Select RBAC Persona Role"
              value={persona}
              onChange={(e) => setPersona(e.target.value as PersonaRole)}
              className="mt-1 w-full rounded bg-[#142033] px-2 py-1 text-[#F1F5F9] border border-[#A7B6CA]/30"
            >
              <option value="administrator">administrator</option>
              <option value="security_analyst">security_analyst</option>
              <option value="identity_engineer">identity_engineer</option>
              <option value="access_owner">access_owner</option>
              <option value="auditor">auditor</option>
            </select>
          </label>
          <label className="block text-[#A7B6CA]">
            Actor Principal (SoD Testing)
            <select
              aria-label="Select Actor ID for Separation of Duties"
              value={actorId}
              onChange={(e) => setActorId(e.target.value)}
              className="mt-1 w-full rounded bg-[#142033] px-2 py-1 font-mono text-[#F1F5F9] border border-[#A7B6CA]/30"
            >
              <option value="usr-secops-01">usr-secops-01 (Requester)</option>
              <option value="usr-owner-02">usr-owner-02 (Approver 1)</option>
              <option value="usr-owner-03">usr-owner-03 (Approver 2)</option>
            </select>
          </label>
        </div>
      </aside>

      {/* Main Content Area */}
      <main className="flex-1 p-6 overflow-y-auto">
        {/* Top Breadcrumbs & Provider Filter */}
        <header className="mb-4 flex flex-wrap items-center justify-between gap-4">
          <div>
            <nav aria-label="Breadcrumb" className="text-xs text-[#A7B6CA]">
              Console / <span className="text-[#38BDF8]">{activeScreen}</span>
            </nav>
            <h2 className="text-xl font-bold text-[#F1F5F9] mt-0.5">
              {activeScreen}
            </h2>
          </div>

          <div className="flex items-center gap-3">
            <label className="text-xs text-[#A7B6CA] flex items-center gap-2">
              Provider Scope:
              <select
                aria-label="Filter by identity provider"
                value={providerFilter}
                onChange={(e) => setProviderFilter(e.target.value)}
                className="rounded bg-[#142033] px-2.5 py-1 text-xs text-[#F1F5F9] border border-[#A7B6CA]/30"
              >
                <option value="all">All Providers (AD, Entra, AWS, ICS)</option>
                <option value="ad">Active Directory (LDAPS)</option>
                <option value="entra">Microsoft Entra ID (Graph)</option>
                <option value="aws">AWS IAM &amp; STS</option>
                <option value="ics">Simulated ICS / OT</option>
              </select>
            </label>
          </div>
        </header>

        <ProvenanceBanner
          sourceModes={overview?.source_modes || ["synthetic_fixture"]}
          lastSync={overview?.connectors?.[0]?.last_sync_at || null}
          labExecutionEnabled={Boolean(overview?.lab_execution_enabled)}
        />

        {errorMsg && (
          <div
            role="alert"
            className="mb-4 rounded-lg bg-[#F87171]/15 border border-[#F87171] p-3 text-sm text-[#F87171] flex justify-between items-center"
          >
            <span>
              <strong>Security / API Notice:</strong> {errorMsg}
            </span>
            <button
              onClick={() => setErrorMsg(null)}
              className="text-xs underline ml-4"
            >
              Dismiss
            </button>
          </div>
        )}

        {actionBanner && (
          <div
            role="status"
            className="mb-4 rounded-lg bg-[#38BDF8]/15 border border-[#38BDF8] p-3 text-sm text-[#38BDF8] flex justify-between items-center"
          >
            <span>{actionBanner}</span>
            <button
              onClick={() => setActionBanner(null)}
              className="text-xs underline ml-4"
            >
              Dismiss
            </button>
          </div>
        )}

        {loading && (
          <div className="rounded-lg bg-[#142033] p-6 text-sm text-[#A7B6CA]">
            Loading tenant-scoped identity security telemetry...
          </div>
        )}

        {/* SCREEN 1: OVERVIEW */}
        {!loading && activeScreen === "Overview" && overview && (
          <div className="space-y-6">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              <div className="rounded-lg bg-[#142033] p-4 border border-[#A7B6CA]/20">
                <div className="text-xs text-[#A7B6CA]">Total Discovered Identities</div>
                <div className="text-2xl font-bold mt-1">
                  {overview.counts.total_identities}
                </div>
                <div className="text-xs text-[#38BDF8] mt-1">
                  Tier-0: {overview.counts.tier0_identities} | OT/ICS:{" "}
                  {overview.counts.ot_ics_identities}
                </div>
              </div>
              <div className="rounded-lg bg-[#142033] p-4 border border-[#A7B6CA]/20">
                <div className="text-xs text-[#A7B6CA]">Privileged Exposure</div>
                <div className="text-2xl font-bold text-[#FBBF24] mt-1">
                  {overview.counts.privileged_identities}
                </div>
                <div className="text-xs text-[#A7B6CA] mt-1">
                  High Risk (&ge;70): {overview.counts.high_risk_identities}
                </div>
              </div>
              <div className="rounded-lg bg-[#142033] p-4 border border-[#A7B6CA]/20">
                <div className="text-xs text-[#A7B6CA]">Open ITDR &amp; ICS Incidents</div>
                <div className="text-2xl font-bold text-[#F87171] mt-1">
                  {overview.counts.open_incidents}
                </div>
                <div className="text-xs text-[#F87171] mt-1">
                  Critical Severity: {overview.counts.critical_incidents}
                </div>
              </div>
              <div className="rounded-lg bg-[#142033] p-4 border border-[#A7B6CA]/20">
                <div className="text-xs text-[#A7B6CA]">IGA Review Completion</div>
                <div className="text-2xl font-bold text-[#4ADE80] mt-1">
                  {overview.counts.review_items_completed} /{" "}
                  {overview.counts.review_items_total}
                </div>
                <div className="text-xs text-[#FBBF24] mt-1">
                  Overdue Items: {overview.counts.review_items_overdue}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <section className="rounded-lg bg-[#142033] p-4 border border-[#A7B6CA]/20">
                <h3 className="text-sm font-semibold text-[#38BDF8] mb-3">
                  Posture &amp; Conditional Access Evaluation Breakdown
                </h3>
                <p className="text-xs text-[#A7B6CA] mb-3">
                  Missing permissions or unverified licences are reported as{" "}
                  <code className="text-[#FBBF24]">UNKNOWN</code> and never
                  counted as PASS.
                </p>
                <div className="grid grid-cols-4 gap-2 text-center">
                  <div className="rounded bg-[#0B1220] p-3">
                    <div className="text-xs text-[#4ADE80]">PASS</div>
                    <div className="text-lg font-bold">
                      {overview.posture_summary.PASS}
                    </div>
                  </div>
                  <div className="rounded bg-[#0B1220] p-3">
                    <div className="text-xs text-[#F87171]">FAIL</div>
                    <div className="text-lg font-bold">
                      {overview.posture_summary.FAIL}
                    </div>
                  </div>
                  <div className="rounded bg-[#0B1220] p-3">
                    <div className="text-xs text-[#FBBF24]">UNKNOWN</div>
                    <div className="text-lg font-bold">
                      {overview.posture_summary.UNKNOWN}
                    </div>
                  </div>
                  <div className="rounded bg-[#0B1220] p-3">
                    <div className="text-xs text-[#A7B6CA]">ERROR</div>
                    <div className="text-lg font-bold">
                      {overview.posture_summary.ERROR}
                    </div>
                  </div>
                </div>
              </section>

              <section className="rounded-lg bg-[#142033] p-4 border border-[#A7B6CA]/20">
                <h3 className="text-sm font-semibold text-[#38BDF8] mb-3">
                  Connector Freshness &amp; Read-Only Guardrails
                </h3>
                <div className="space-y-2 text-xs">
                  {overview.connectors.map((c: any) => (
                    <div
                      key={c.id}
                      className="flex items-center justify-between rounded bg-[#0B1220] px-3 py-2"
                    >
                      <div>
                        <div className="font-medium text-[#F1F5F9]">{c.name}</div>
                        <div className="text-[#A7B6CA] font-mono">
                          Mode: {c.source_mode} | Licence: {c.licence_tier}
                        </div>
                      </div>
                      <SeverityBadge severity={c.last_sync_status} />
                    </div>
                  ))}
                </div>
              </section>
            </div>
          </div>
        )}

        {/* SCREEN 2: INVENTORY */}
        {!loading && activeScreen === "Inventory" && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <input
                type="search"
                aria-label="Search identities by principal name, display name, or external ID"
                placeholder="Filter users, service principals, IAM roles, OT operators..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-full md:w-96 rounded-lg bg-[#142033] px-3 py-2 text-sm text-[#F1F5F9] border border-[#A7B6CA]/30"
              />
              <span className="text-xs text-[#A7B6CA]">
                Showing {filteredIdentities.length} tenant-scoped records
              </span>
            </div>

            <div className="overflow-x-auto rounded-lg bg-[#142033] border border-[#A7B6CA]/20">
              <table className="w-full text-left text-xs">
                <thead className="bg-[#0B1220] text-[#A7B6CA] uppercase">
                  <tr>
                    <th className="p-3">Principal / Display Name</th>
                    <th className="p-3">Provider &amp; Provenance</th>
                    <th className="p-3">Type / Tier</th>
                    <th className="p-3">MFA Evidence</th>
                    <th className="p-3">Risk Score (0-100)</th>
                    <th className="p-3">Evidence</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#A7B6CA]/15">
                  {filteredIdentities.map((id) => (
                    <tr
                      key={id.id}
                      onClick={() => setSelectedIdentity(id)}
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          setSelectedIdentity(id);
                        }
                      }}
                      className="cursor-pointer hover:bg-[#0B1220]/50"
                    >
                      <td className="p-3">
                        <div className="font-semibold text-[#F1F5F9]">
                          {id.display_name}
                        </div>
                        <div className="font-mono text-[#A7B6CA]">
                          {id.principal_name}
                        </div>
                      </td>
                      <td className="p-3 font-mono">
                        <span className="uppercase text-[#38BDF8]">
                          {id.provider}
                        </span>{" "}
                        ({id.source_mode})
                      </td>
                      <td className="p-3">
                        <span className="rounded bg-[#0B1220] px-2 py-0.5 font-mono">
                          {id.identity_type} / {id.tier}
                        </span>
                      </td>
                      <td className="p-3">
                        {id.mfa_enrolled === null ? (
                          <SeverityBadge severity="UNKNOWN" />
                        ) : id.mfa_enrolled ? (
                          <SeverityBadge severity="PASS" />
                        ) : (
                          <SeverityBadge severity="FAIL" />
                        )}
                      </td>
                      <td className="p-3 font-mono font-bold">
                        <span
                          className={
                            id.risk_score >= 70
                              ? "text-[#F87171]"
                              : "text-[#4ADE80]"
                          }
                        >
                          {id.risk_score} / 100
                        </span>
                      </td>
                      <td className="p-3 font-mono text-[#38BDF8]">
                        {id.evidence_id?.slice(0, 8)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {selectedIdentity && (
              <div
                role="dialog"
                aria-label="Identity Detail Drawer"
                className="rounded-lg bg-[#142033] p-4 border border-[#38BDF8]"
              >
                <div className="flex justify-between items-center mb-2">
                  <h3 className="text-sm font-bold text-[#38BDF8]">
                    Identity Evidence &amp; Risk Breakdown:{" "}
                    {selectedIdentity.display_name}
                  </h3>
                  <button
                    onClick={() => setSelectedIdentity(null)}
                    className="text-xs text-[#A7B6CA] underline"
                  >
                    Close Drawer
                  </button>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                  <div className="rounded bg-[#0B1220] p-3 font-mono">
                    <div>External ID: {selectedIdentity.external_id}</div>
                    <div>Owner: {selectedIdentity.owner_id || "UNASSIGNED (ORPHAN)"}</div>
                    <div>Evidence ID: {selectedIdentity.evidence_id}</div>
                    <div className="mt-2 text-[#FBBF24]">
                      Unknown Factors:{" "}
                      {JSON.stringify(selectedIdentity.unknown_factors)}
                    </div>
                  </div>
                  <pre className="rounded bg-[#0B1220] p-3 font-mono overflow-x-auto">
                    {JSON.stringify(selectedIdentity.raw_attributes, null, 2)}
                  </pre>
                </div>
              </div>
            )}
          </div>
        )}

        {/* SCREEN 3: IDENTITY GRAPH */}
        {!loading && activeScreen === "Identity graph" && graphData && (
          <div className="space-y-6">
            <div className="rounded-lg bg-[#142033] p-4 border border-[#A7B6CA]/20">
              <h3 className="text-sm font-semibold text-[#38BDF8] mb-2">
                Discovered Inherited Privilege &amp; Tier-0 Escalation Paths (Cycle-Safe BFS)
              </h3>
              <p className="text-xs text-[#A7B6CA] mb-4">
                Nodes: {graphData.node_count} | Edges: {graphData.edge_count} |
                Cycles Safely Terminated: {graphData.cycles_safely_terminated}
              </p>
              <div className="space-y-3">
                {graphData.privilege_paths.map((p: any, idx: number) => (
                  <div
                    key={idx}
                    className="rounded bg-[#0B1220] p-3 border border-[#F87171]/40 text-xs"
                  >
                    <div className="font-semibold text-[#F87171] mb-1">
                      Privilege Path #{idx + 1}: {p.start_node_id} &rarr;{" "}
                      {p.target_label} ({p.hop_count} hop(s))
                    </div>
                    <ol className="list-decimal list-inside space-y-1 text-[#A7B6CA] font-mono">
                      {p.hops.map((h: any, hIdx: number) => (
                        <li key={hIdx}>
                          <span className="text-[#F1F5F9]">{h.source_label}</span>{" "}
                          --[{h.edge_type}]--&gt;{" "}
                          <span className="text-[#38BDF8]">{h.target_label}</span>{" "}
                          (Evidence: {h.evidence_id.slice(0, 8)} | {h.explanation})
                        </li>
                      ))}
                    </ol>
                  </div>
                ))}
              </div>
            </div>

            {/* Accessible Tabular Alternative required by design.md */}
            <div className="rounded-lg bg-[#142033] p-4 border border-[#A7B6CA]/20">
              <h3 className="text-sm font-semibold text-[#F1F5F9] mb-3">
                Accessible Tabular Graph Edges &amp; Evidence
              </h3>
              <table className="w-full text-left text-xs">
                <thead className="bg-[#0B1220] text-[#A7B6CA]">
                  <tr>
                    <th className="p-2">Source Principal</th>
                    <th className="p-2">Relationship</th>
                    <th className="p-2">Target Entitlement / Group</th>
                    <th className="p-2">Privileged Path</th>
                    <th className="p-2">Evidence ID</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#A7B6CA]/15">
                  {graphData.edges.map((e: any, i: number) => (
                    <tr key={i}>
                      <td className="p-2 font-mono">{e.source_label}</td>
                      <td className="p-2 font-mono text-[#38BDF8]">{e.edge_type}</td>
                      <td className="p-2 font-mono">{e.target_label}</td>
                      <td className="p-2">
                        <SeverityBadge
                          severity={e.is_privileged_path ? "CRITICAL" : "INFO"}
                        />
                      </td>
                      <td className="p-2 font-mono">{e.evidence_id.slice(0, 12)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* SCREEN 4: PAM */}
        {!loading && activeScreen === "PAM" && (
          <div className="space-y-6">
            <div className="rounded-lg bg-[#142033] p-4 border border-[#A7B6CA]/20 flex flex-wrap items-center justify-between gap-4">
              <div>
                <h3 className="text-sm font-semibold text-[#38BDF8]">
                  Time-Limited Privileged Access Requests &amp; Dual Approval Queue
                </h3>
                <p className="text-xs text-[#A7B6CA]">
                  Separation of Duties enforced: self-approval is rejected (HTTP 403); two distinct approvers required. No password vault claims.
                </p>
              </div>
              <button
                onClick={handleCreatePamRequest}
                className="rounded-lg bg-[#38BDF8] px-4 py-2 text-xs font-bold text-[#0B1220] hover:opacity-90"
              >
                + Propose Time-Limited Tier-0 Grant (60m)
              </button>
            </div>

            <div className="rounded-lg bg-[#142033] p-4 border border-[#A7B6CA]/20">
              <h4 className="text-xs font-semibold uppercase text-[#A7B6CA] mb-3">
                Access Requests &amp; Approval State Machine
              </h4>
              {accessData.requests.length === 0 ? (
                <p className="text-xs text-[#A7B6CA]">
                  No time-limited PAM requests queued yet. Click above to propose a request.
                </p>
              ) : (
                <div className="space-y-2">
                  {accessData.requests.map((r: any) => (
                    <div
                      key={r.id}
                      className="flex flex-wrap items-center justify-between gap-3 rounded bg-[#0B1220] p-3 text-xs"
                    >
                      <div>
                        <div className="font-semibold text-[#F1F5F9]">
                          {r.entitlement_name} &mdash; Ticket {r.ticket_ref}
                        </div>
                        <div className="font-mono text-[#A7B6CA]">
                          Requester: {r.requester_id} | State: {r.state} | Approvals:{" "}
                          {r.approvals_received}/{r.approvals_required}
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          onClick={() => handleApprovePamRequest(r.id)}
                          disabled={!["requested", "reviewed"].includes(r.state)}
                          title={
                            r.requester_id === actorId
                              ? "Separation of Duties: switch Actor ID in sidebar to approve independently"
                              : "Approve request independently"
                          }
                          className="rounded bg-[#4ADE80]/20 border border-[#4ADE80] px-3 py-1 text-[#4ADE80] disabled:opacity-40"
                        >
                          Approve as {actorId}
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {/* SCREEN 5: IGA */}
        {!loading && activeScreen === "IGA" && (
          <div className="space-y-6">
            <div className="rounded-lg bg-[#142033] p-4 border border-[#A7B6CA]/20 flex flex-wrap items-center justify-between gap-4">
              <div>
                <h3 className="text-sm font-semibold text-[#38BDF8]">
                  Access Certification Campaigns &amp; Non-Destructive JML Lifecycle Simulator
                </h3>
                <p className="text-xs text-[#A7B6CA]">
                  Simulated Joiner/Mover/Leaver workflows generate auditable evidence and SoD checks without modifying live directory accounts.
                </p>
              </div>
              <button
                onClick={handleSimulateLeaver}
                className="rounded-lg bg-[#38BDF8] px-4 py-2 text-xs font-bold text-[#0B1220]"
              >
                Run Simulated Leaver Offboarding (Dormant Contractor 09)
              </button>
            </div>

            <div className="rounded-lg bg-[#142033] p-4 border border-[#A7B6CA]/20">
              <h4 className="text-xs font-semibold uppercase text-[#A7B6CA] mb-3">
                Certification Review Items
              </h4>
              <div className="space-y-2 text-xs">
                {reviewsData.items.map((item: any) => (
                  <div
                    key={item.id}
                    className="flex flex-wrap items-center justify-between gap-3 rounded bg-[#0B1220] p-3"
                  >
                    <div>
                      <div className="font-semibold text-[#F1F5F9]">
                        {item.identity_display} &rarr; {item.entitlement_name}
                      </div>
                      <div className="font-mono text-[#A7B6CA]">
                        Owner: {item.owner_id} | Decision: {item.decision}
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      {item.is_overdue && <SeverityBadge severity="WARNING" />}
                      <SeverityBadge severity={item.decision} />
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* SCREEN 6: CONDITIONAL ACCESS & POSTURE */}
        {!loading && activeScreen === "Conditional Access" && (
          <div className="space-y-4">
            <div className="rounded-lg bg-[#142033] p-4 border border-[#A7B6CA]/20">
              <h3 className="text-sm font-semibold text-[#38BDF8] mb-2">
                Conditional Access &amp; Identity Posture Rule Evaluations
              </h3>
              <div className="space-y-2 text-xs">
                {findings.map((f) => (
                  <div
                    key={f.id}
                    className="rounded bg-[#0B1220] p-3 border border-[#A7B6CA]/20 flex flex-col md:flex-row justify-between gap-3"
                  >
                    <div>
                      <div className="font-semibold text-[#F1F5F9]">
                        [{f.rule_id} v{f.rule_version}] {f.rule_name} &mdash;{" "}
                        <span className="text-[#38BDF8]">{f.target_display}</span>
                      </div>
                      <p className="text-[#A7B6CA] mt-1">{f.rationale}</p>
                      <p className="text-[#38BDF8] font-mono mt-1">
                        Remediation Hint: {f.remediation_hint}
                      </p>
                    </div>
                    <div className="flex flex-col items-end gap-1 shrink-0">
                      <SeverityBadge severity={f.status} />
                      <span className="font-mono text-[11px] text-[#A7B6CA]">
                        {f.mitre_technique || f.category}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* SCREEN 7: ITDR & ICS/OT */}
        {!loading && activeScreen === "ITDR" && (
          <div className="space-y-4">
            {incidents.map((inc) => (
              <div
                key={inc.id}
                className="rounded-lg bg-[#142033] p-4 border border-[#A7B6CA]/20 space-y-2 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-bold text-sm text-[#F1F5F9]">
                    [{inc.rule_id}] {inc.title}
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="rounded bg-[#0B1220] px-2 py-0.5 font-mono text-[#38BDF8]">
                      {inc.mitre_framework}: {inc.mitre_technique_id}
                    </span>
                    <SeverityBadge severity={inc.severity} />
                  </div>
                </div>
                <div className="font-mono text-[#A7B6CA]">
                  Actor: {inc.actor_id} | Target: {inc.target_id} | Domain:{" "}
                  {inc.domain} | Correlated Events: {inc.event_count}
                </div>
                <div className="rounded bg-[#0B1220] p-3 space-y-1">
                  <div className="font-semibold text-[#4ADE80]">
                    Observed Telemetry Facts:
                  </div>
                  <ul className="list-disc list-inside text-[#F1F5F9]">
                    {inc.observed_facts.map((fact: string, i: number) => (
                      <li key={i}>{fact}</li>
                    ))}
                  </ul>
                  <div className="font-semibold text-[#FBBF24] pt-2">
                    Analytical Inference &amp; Safety Guidance:
                  </div>
                  <p className="text-[#A7B6CA]">{inc.inferred_assessment}</p>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* SCREEN 8: ZERO TRUST POLICY SIMULATOR */}
        {!loading && activeScreen === "Zero Trust" && (
          <div className="rounded-lg bg-[#142033] p-4 border border-[#A7B6CA]/20 space-y-4 text-xs">
            <h3 className="text-sm font-semibold text-[#38BDF8]">
              Deny-by-Default Zero Trust Decision Simulator (Policy v2.1.0)
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
              <label className="block">
                Identity Tier
                <select
                  value={ztTier}
                  onChange={(e) => setZtTier(e.target.value)}
                  className="mt-1 w-full rounded bg-[#0B1220] p-2"
                >
                  <option value="Tier0">Tier0 (Domain / Global Admin)</option>
                  <option value="OT">OT (Purdue Level 2 HMI)</option>
                  <option value="Tier2">Tier2 (Standard User)</option>
                </select>
              </label>
              <label className="flex items-center gap-2 pt-5">
                <input
                  type="checkbox"
                  checked={ztMfa}
                  onChange={(e) => setZtMfa(e.target.checked)}
                />
                MFA Verified
              </label>
              <label className="flex items-center gap-2 pt-5">
                <input
                  type="checkbox"
                  checked={ztPhishRes}
                  onChange={(e) => setZtPhishRes(e.target.checked)}
                />
                Phishing-Resistant (FIDO2)
              </label>
              <label className="flex items-center gap-2 pt-5">
                <input
                  type="checkbox"
                  checked={ztOmitSignal}
                  onChange={(e) => setZtOmitSignal(e.target.checked)}
                />
                Simulate Missing Device Signal (Tests UNKNOWN Deny)
              </label>
            </div>
            <button
              onClick={handleRunZeroTrustEval}
              className="rounded-lg bg-[#38BDF8] px-4 py-2 font-bold text-[#0B1220]"
            >
              Evaluate Zero Trust Decision
            </button>

            {ztDecision && (
              <div className="rounded bg-[#0B1220] p-4 border border-[#38BDF8]/40 space-y-2">
                <div className="flex items-center gap-3">
                  <span className="font-bold">Decision Outcome:</span>
                  <SeverityBadge severity={ztDecision.outcome} />
                  <span className="font-mono">
                    Access Permitted: {String(ztDecision.access_permitted)}
                  </span>
                </div>
                <div className="font-mono text-[#A7B6CA]">
                  Rationale: {JSON.stringify(ztDecision.rationale)}
                </div>
              </div>
            )}
          </div>
        )}

        {/* SCREEN 9: CONTROLLED REMEDIATION */}
        {!loading && activeScreen === "Remediation" && (
          <div className="space-y-4">
            <div className="rounded-lg bg-[#142033] p-4 border border-[#A7B6CA]/20 flex flex-wrap items-center justify-between gap-4">
              <div>
                <h3 className="text-sm font-semibold text-[#38BDF8]">
                  Controlled Remediation &amp; Multi-Gate Lab Executor
                </h3>
                <p className="text-xs text-[#A7B6CA]">
                  Live writes are disabled by default (LAB_EXECUTION_ENABLED=false). All executions recheck independent approval, expiry, allowlist, and evidence freshness.
                </p>
              </div>
              <button
                onClick={handleCreateRemediationProposal}
                className="rounded-lg bg-[#38BDF8] px-4 py-2 text-xs font-bold text-[#0B1220]"
              >
                + Create Dry-Run Containment Proposal
              </button>
            </div>

            <div className="space-y-3 text-xs">
              {remediations.items.map((rem: any) => (
                <div
                  key={rem.id}
                  className="rounded-lg bg-[#142033] p-4 border border-[#A7B6CA]/20 space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="font-bold text-sm">{rem.title}</div>
                    <SeverityBadge severity={rem.state} />
                  </div>
                  <div className="font-mono text-[#A7B6CA]">
                    Requester: {rem.requester_id} | Approver:{" "}
                    {rem.approver_id || "PENDING_INDEPENDENT_APPROVER"} | Target:{" "}
                    {rem.target_host}
                  </div>
                  <div className="rounded bg-[#0B1220] p-3 font-mono">
                    <div>Impact: {rem.impact_assessment}</div>
                    <div className="text-[#38BDF8] mt-1">
                      Rollback Plan: {rem.rollback_plan}
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-2 pt-2">
                    <button
                      onClick={() => handleApproveRemediation(rem.id)}
                      className="rounded bg-[#4ADE80]/20 border border-[#4ADE80] px-3 py-1 text-[#4ADE80]"
                    >
                      1. Approve Independently as {actorId}
                    </button>
                    <button
                      onClick={() => handleExecuteRemediation(rem.id, true)}
                      className="rounded bg-[#38BDF8]/20 border border-[#38BDF8] px-3 py-1 text-[#38BDF8]"
                    >
                      2. Execute Safe Dry-Run Verification
                    </button>
                    <button
                      onClick={() => handleExecuteRemediation(rem.id, false)}
                      className="rounded bg-[#F87171]/20 border border-[#F87171] px-3 py-1 text-[#F87171]"
                    >
                      3. Attempt Live Write (Blocked when LAB_EXECUTION_ENABLED=false)
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* SCREEN 10: INTEGRATIONS */}
        {!loading && activeScreen === "Integrations" && (
          <div className="space-y-4 text-xs">
            <div className="rounded-lg bg-[#142033] p-4 border border-[#A7B6CA]/20">
              <h3 className="text-sm font-semibold text-[#38BDF8] mb-2">
                Splunk HEC Delivery Health &amp; Dead-Letter Queue Reconciliation
              </h3>
              <div className="font-mono">
                Delivered Events: {connectors.splunk_hec_health?.delivered || 0} |
                Retrying: {connectors.splunk_hec_health?.retrying || 0} |
                Dead-Letter Queue: {connectors.splunk_hec_health?.dead_letter || 0}
              </div>
            </div>
            <div className="space-y-2">
              {connectors.items.map((c: any) => (
                <div
                  key={c.id}
                  className="rounded-lg bg-[#142033] p-4 border border-[#A7B6CA]/20 flex justify-between items-center"
                >
                  <div>
                    <div className="font-bold text-sm">{c.name}</div>
                    <div className="font-mono text-[#A7B6CA]">
                      Endpoint: {c.endpoint_url} | Secret Ref: {c.secret_ref}
                    </div>
                    <div className="font-mono text-[#38BDF8] mt-1">
                      Granted Scopes: {JSON.stringify(c.scopes_granted)}
                    </div>
                  </div>
                  <SeverityBadge severity={c.read_only ? "READ_ONLY" : "WARN"} />
                </div>
              ))}
            </div>
          </div>
        )}

        {/* SCREEN 11: REPORTS */}
        {!loading && activeScreen === "Reports" && reportsData && (
          <div className="rounded-lg bg-[#142033] p-4 border border-[#A7B6CA]/20 space-y-4 text-xs">
            <h3 className="text-sm font-semibold text-[#38BDF8]">
              Executive Summary &amp; Redacted Evidence Export
            </h3>
            <pre className="rounded bg-[#0B1220] p-4 font-mono overflow-x-auto">
              {JSON.stringify(reportsData.summary, null, 2)}
            </pre>
          </div>
        )}

        {/* SCREEN 12: AUDIT */}
        {!loading && activeScreen === "Audit" && (
          <div className="rounded-lg bg-[#142033] p-4 border border-[#A7B6CA]/20 space-y-4 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-[#38BDF8]">
                Append-Only Cryptographic Hash-Chained Audit Timeline
              </h3>
              {auditData.chain_integrity && (
                <SeverityBadge
                  severity={
                    auditData.chain_integrity.valid ? "CHAIN_VALID" : "TAMPERED"
                  }
                />
              )}
            </div>
            <div className="space-y-2 font-mono">
              {auditData.items.map((a: any) => (
                <div key={a.id} className="rounded bg-[#0B1220] p-3">
                  <div>
                    #{a.sequence_no} [{a.created_at}] Actor: {a.actor_id} (
                    {a.actor_role}) &rarr; Action:{" "}
                    <span className="text-[#38BDF8]">{a.action}</span> (
                    {a.outcome})
                  </div>
                  <div className="text-[11px] text-[#A7B6CA] truncate">
                    prev_hash: {a.prev_hash} | entry_hash: {a.entry_hash}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* SCREEN 13: SETTINGS */}
        {!loading && activeScreen === "Settings" && settingsData && (
          <div className="rounded-lg bg-[#142033] p-4 border border-[#A7B6CA]/20 space-y-3 text-xs">
            <h3 className="text-sm font-semibold text-[#38BDF8]">
              Tenant Guardrails, Retention &amp; Connector Kill Switch
            </h3>
            <pre className="rounded bg-[#0B1220] p-4 font-mono overflow-x-auto">
              {JSON.stringify(settingsData, null, 2)}
            </pre>
          </div>
        )}
      </main>
    </div>
  );
}
