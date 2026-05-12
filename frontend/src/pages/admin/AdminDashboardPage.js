import React, { useCallback, useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import AdminLayout from "../../components/layouts/AdminLayout";
import {
  DataTable, EmptyState, ErrorState, Icon, LoadingState,
  Panel, PortalPageHeader, StatCard, StatusPill, useToast,
} from "../../components/PortalShell";
import HuntStatusBadge from "../../components/hunts/HuntStatusBadge";
import { alerts }       from "../../services/alertsApi";
import { auditLogs }    from "../../services/auditApi";
import { clients }      from "../../services/clientsApi";
import { correlations } from "../../services/correlationApi";
import { dashboards }   from "../../services/dashboardsApi";
import { health }       from "../../services/healthApi";
import { hunting }      from "../../services/huntsApi";
import { iocs }         from "../../services/iocsApi";
import { platform }     from "../../services/platformApi";
import { reports }      from "../../services/reportsApi";
import { sourceHealth } from "../../services/sourceHealthApi";
import { sources }      from "../../services/sourcesApi";

// ── Constants ────────────────────────────────────────────────────────────────
const REFRESH_MS = 30000;

const JOB_TYPE_LABELS = {
  full_hunt: "Full Hunt", collection: "Collection",
  nlp: "NLP", correlation: "Correlation", report_gen: "Report",
};

const SEV_ORDER   = ["critical", "high", "medium", "low", "info"];
const SEV_COLORS  = { critical: "var(--red)", high: "var(--amber)", medium: "var(--blue)", low: "var(--teal)", info: "var(--text-3)" };
const SEV_BG      = { critical: "var(--red-soft)", high: "var(--amber-soft)", medium: "var(--blue-soft)", low: "var(--teal-soft)", info: "var(--border)" };

// ── Helpers ──────────────────────────────────────────────────────────────────
function rel(iso) {
  if (!iso) return "—";
  const s = Math.floor((Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60)    return `${s}s ago`;
  if (s < 3600)  return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}
function compact(n) {
  if (n == null) return "—";
  if (n < 1000)       return String(n);
  if (n < 1_000_000)  return `${(n / 1000).toFixed(1).replace(/\.0$/, "")}k`;
  return `${(n / 1_000_000).toFixed(1).replace(/\.0$/, "")}M`;
}
function truncate(s, n = 40) { return s && s.length > n ? s.slice(0, n - 1) + "…" : (s || ""); }
function tc(v) { return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase()); }
function within24h(iso) { return iso && (Date.now() - new Date(iso).getTime()) < 86_400_000; }
function withinHours(iso, h) { return iso && (Date.now() - new Date(iso).getTime()) < h * 3_600_000; }
function duration(start, end) {
  if (!start) return "—";
  const ms = (end ? new Date(end) : new Date()) - new Date(start);
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s`;
  return `${Math.floor(s / 60)}m ${s % 60}s`;
}
function severityTone(v) {
  return { critical: "critical", high: "warning", medium: "info", low: "success", info: "neutral" }[v] || "neutral";
}
function iocTypeTone(t) {
  return { ip: "neutral", domain: "neutral", url: "warning", cve: "info",
           md5: "info", sha1: "info", sha256: "info", email: "neutral" }[t] || "neutral";
}
function riskClass(score) {
  if (score >= 75) return "risk-pill--critical";
  if (score >= 50) return "risk-pill--warning";
  if (score >= 25) return "risk-pill--info";
  return "risk-pill--neutral";
}
function metricDot(status) {
  if (status === "ok")   return "is-ok";
  if (status === "warn") return "is-warn";
  if (status === "err")  return "is-err";
  return "";
}

// ── Sub-component: Hunting Pipeline ─────────────────────────────────────────
const PIPELINE_STAGES = [
  { id: "collection",   label: "Collection",       icon: "collections", sub: "articles ingested" },
  { id: "nlp",          label: "NLP Analysis",     icon: "search",      sub: "docs classified" },
  { id: "ioc",          label: "IoC Extraction",   icon: "iocs",        sub: "indicators stored" },
  { id: "structuring",  label: "Threat Structuring",icon: "sources",    sub: "threat entities" },
  { id: "integration",  label: "Client Integration",icon: "clients",    sub: "tenants connected" },
  { id: "correlation",  label: "Correlation",      icon: "jobs",        sub: "IoC ↔ log matches" },
  { id: "restitution",  label: "Restitution",      icon: "reports",     sub: "reports generated" },
];

function HuntingPipeline({ jobs, totalIocs, totalFindings, clientList, reportList }) {
  const j = jobs || [];

  const collJobs   = j.filter((x) => x.type === "collection" && within24h(x.created_at));
  const nlpJobs    = j.filter((x) => x.type === "nlp" && x.status === "success" && within24h(x.created_at));
  const huntJobs   = j.filter((x) => x.type === "full_hunt" && within24h(x.created_at));
  const activeClients = (clientList || []).filter((c) => c.is_active && c.connection_type);
  const readyReports  = (reportList || []).filter(
    (r) => (r.status === "ready" || r.review_status === "generated") && withinHours(r.created_at, 168)
  );

  const counts = [
    collJobs.length,
    nlpJobs.length,
    totalIocs != null ? totalIocs : 0,
    huntJobs.filter((x) => x.status === "success").length,
    activeClients.length,
    totalFindings != null ? totalFindings : 0,
    readyReports.length,
  ];

  const recentActivity = [
    collJobs.some((x) => withinHours(x.created_at, 0.083)),
    nlpJobs.some((x) => withinHours(x.created_at, 0.083)),
    totalIocs > 0,
    huntJobs.some((x) => withinHours(x.created_at, 0.083)),
    activeClients.length > 0,
    totalFindings > 0,
    readyReports.length > 0,
  ];

  return (
    <div className="pipeline-row">
      {PIPELINE_STAGES.map((stage, i) => {
        const count  = counts[i];
        const active = count > 0;
        const flowing = recentActivity[i];
        return (
          <React.Fragment key={stage.id}>
            <div className={`pipeline-stage${active ? " is-active" : " is-dim"}`}>
              <span className="pipeline-stage__num">{String(i + 1).padStart(2, "0")}</span>
              <span className="pipeline-stage__icon">
                <Icon name={stage.icon} size={22} color={active ? "var(--teal)" : "var(--text-3)"} />
              </span>
              <div className="pipeline-stage__label">{stage.label}</div>
              <div className="pipeline-stage__value">{compact(count)}</div>
              <div className="pipeline-stage__sub">{stage.sub}</div>
            </div>
            {i < PIPELINE_STAGES.length - 1 && (
              <div className={`pipeline-arrow${flowing ? " is-flowing" : ""}`} aria-hidden="true" />
            )}
          </React.Fragment>
        );
      })}
    </div>
  );
}

// ── Sub-component: Severity Bar Chart (pure CSS) ─────────────────────────────
function SeverityChart({ counts }) {
  if (!counts) return <ErrorState label="Severity data unavailable." />;
  const total = SEV_ORDER.reduce((s, k) => s + (counts[k] || 0), 0);
  if (total === 0) return <EmptyState label="No open alerts — your tenants are quiet." />;
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: ".6rem" }}>
      {SEV_ORDER.map((sev) => {
        const val = counts[sev] || 0;
        const pct = total > 0 ? Math.round((val / total) * 100) : 0;
        return (
          <div key={sev} style={{ display: "flex", alignItems: "center", gap: ".75rem" }}>
            <div style={{ width: "58px", fontSize: ".72rem", fontWeight: 700, color: SEV_COLORS[sev], textTransform: "uppercase", letterSpacing: ".06em", flexShrink: 0 }}>
              {sev}
            </div>
            <div style={{ flex: 1, height: "8px", background: "var(--bg-input)", borderRadius: "4px", overflow: "hidden" }}>
              <div style={{ height: "100%", width: `${pct}%`, background: SEV_COLORS[sev], borderRadius: "4px", transition: "width .4s" }} />
            </div>
            <div style={{ width: "36px", textAlign: "right", fontSize: ".78rem", fontWeight: 700, color: "var(--text-1)", flexShrink: 0 }}>{val}</div>
            <div style={{ width: "34px", textAlign: "right", fontSize: ".7rem", color: "var(--text-3)", flexShrink: 0 }}>{pct}%</div>
          </div>
        );
      })}
      <div style={{ borderTop: "1px solid var(--border)", marginTop: ".25rem", paddingTop: ".5rem", display: "flex", justifyContent: "space-between", fontSize: ".72rem", color: "var(--text-3)" }}>
        <span>Total open</span>
        <span style={{ fontWeight: 700, color: "var(--text-1)" }}>{total}</span>
      </div>
    </div>
  );
}

// ── Sub-component: Services Pills ────────────────────────────────────────────
function ServicesPills({ checks }) {
  if (!checks) return null;
  return (
    <div className="service-pill-row">
      {Object.entries(checks).map(([svc, status]) => {
        const ok = status === "ok";
        const tone = ok ? "success" : status === "degraded" ? "warning" : "critical";
        return (
          <StatusPill key={svc} tone={tone}>
            {tc(svc)} {ok ? "✓" : "✕"}
          </StatusPill>
        );
      })}
    </div>
  );
}

// ── Sub-component: Activity Feed ─────────────────────────────────────────────
function ActivityFeed({ events }) {
  if (!events || events.length === 0) return null;
  function initials(email) {
    if (!email) return "HU";
    const [local] = email.split("@");
    const parts = local.split(/[._-]+/).filter(Boolean);
    return parts.length >= 2
      ? `${parts[0][0]}${parts[1][0]}`.toUpperCase()
      : local.slice(0, 2).toUpperCase();
  }
  return (
    <div className="activity-feed">
      {events.slice(0, 10).map((ev, i) => (
        <div key={ev.id || i} className="activity-row">
          <div className="activity-row__avatar">{initials(ev.user_email || ev.actor)}</div>
          <div className="activity-row__body">
            <div className="activity-row__line">
              <span style={{ fontWeight: 600 }}>{ev.action || ev.event_type || "Event"}</span>
              {ev.target_type && <span style={{ color: "var(--text-2)" }}> · {tc(ev.target_type)}</span>}
              {ev.target_id && <span style={{ fontFamily: "IBM Plex Mono", fontSize: ".74rem", color: "var(--text-3)" }}> {String(ev.target_id).slice(0, 8)}</span>}
            </div>
            <div className="activity-row__meta">{ev.user_email || ev.actor || "system"} · {rel(ev.created_at || ev.timestamp)}</div>
          </div>
        </div>
      ))}
    </div>
  );
}

// ── Main Page ─────────────────────────────────────────────────────────────────
export default function AdminDashboardPage() {
  const navigate = useNavigate();
  const toast    = useToast();

  const [data, setData]           = useState({});
  const [loading, setLoading]     = useState(true);
  const [errors, setErrors]       = useState({});
  const [lastAt, setLastAt]       = useState(null);
  const [tick, setTick]           = useState(0);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [slowLoad, setSlowLoad]   = useState(false);
  const slowTimer = useRef(null);

  const load = useCallback(async () => {
    setLoading(true);
    setErrors({});
    setSlowLoad(false);
    slowTimer.current = setTimeout(() => setSlowLoad(true), 8000);

    const safe = (promise, key) =>
      promise.then((r) => r.data).catch((e) => {
        const msg = e.response?.data?.detail || e.message || "Unavailable";
        setErrors((prev) => ({ ...prev, [key]: msg }));
        return null;
      });

    const [soc, oa, rh, cl, rp, hl, ob, ic, co, sr, sh, au] = await Promise.all([
      safe(dashboards.soc(),                   "soc"),
      safe(alerts.list({ status: "open" }),    "alerts"),
      safe(hunting.list({ status: "running" }),"runningHunts"),
      safe(clients.list(),                     "clients"),
      safe(reports.list(),                     "reports"),
      safe(health.deep(),                      "health"),
      safe(platform.observability(),           "obs"),
      safe(iocs.list({ limit: 6 }),            "iocs"),
      safe(correlations.list({ limit: 6 }),    "corr"),
      safe(sources.list(),                     "sources"),
      safe(sourceHealth.list(),                "sourceHealth"),
      safe(auditLogs.list({ limit: 10 }),      "audit"),
    ]);

    clearTimeout(slowTimer.current);
    setData({ soc, openAlerts: oa, runningHunts: rh, clients: cl, reports: rp,
              health: hl, obs: ob, iocs: ic, corr: co, sources: sr,
              sourceHealth: sh, audit: au });
    setLastAt(Date.now());
    setLoading(false);
    setSlowLoad(false);
  }, []);

  useEffect(() => { load(); return () => clearTimeout(slowTimer.current); }, [load]);

  // Auto-refresh — pauses when tab hidden
  useEffect(() => {
    if (!autoRefresh) return undefined;
    const t = setInterval(() => {
      if (!document.hidden) load();
    }, REFRESH_MS);
    const vis = () => { if (!document.hidden && autoRefresh) load(); };
    document.addEventListener("visibilitychange", vis);
    return () => { clearInterval(t); document.removeEventListener("visibilitychange", vis); };
  }, [autoRefresh, load]);

  // Relative-time ticker
  useEffect(() => {
    const t = setInterval(() => setTick((n) => n + 1), 10000);
    return () => clearInterval(t);
  }, []);

  // ── Derived values ──────────────────────────────────────────────────────
  const { soc, openAlerts, runningHunts, clients: cl, reports: rp,
          health: hl, obs, iocs: ic, corr, sources: sr, sourceHealth: sh, audit } = data;

  const totalClients    = cl ? cl.length : null;
  const activeClients   = cl ? cl.filter((c) => c.is_active).length : 0;
  const inactiveClients = cl && totalClients != null ? totalClients - activeClients : 0;

  const openAlertsCount = soc?.open_alerts ?? (openAlerts ? openAlerts.length : null);
  const critCount       = openAlerts ? openAlerts.filter((a) => a.severity === "critical").length : 0;
  const sevCounts       = soc?.severity_counts || null;

  const runningCount    = runningHunts ? runningHunts.length : null;
  const recentJobs      = soc?.recent_jobs || [];
  const last24hJobs     = recentJobs.filter((j) => within24h(j.created_at)).length;

  const totalIocs       = soc?.total_iocs ?? null;
  const totalFindings   = soc?.total_correlation_findings ?? null;

  const hlStatus        = hl?.status ?? null;
  const hlChecks        = hl?.checks || null;
  const okServices      = hlChecks ? Object.values(hlChecks).filter((v) => v === "ok").length : 0;
  const totalServices   = hlChecks ? Object.keys(hlChecks).length : 0;

  const awaitingReview  = rp ? rp.filter((r) => r.review_status === "generated" || r.status === "ready") : [];

  const obsMetrics      = obs?.metrics || [];
  const KEY_METRICS     = ["backend_up", "request_rate", "latency_p95_ms", "host_cpu_percent"];
  const miniMetrics     = KEY_METRICS.map((k) => obsMetrics.find((m) => m.key === k)).filter(Boolean);

  const clientMap       = (cl || []).reduce((m, c) => { m[c.id] = c.name; return m; }, {});

  // Source health merge
  const shMap = (Array.isArray(sh) ? sh : []).reduce((m, s) => { m[s.source_id || s.id] = s; return m; }, {});
  const sourcesWithHealth = (sr || []).slice(0, 8).map((s) => {
    const h = shMap[s.id];
    let status = "neutral";
    if (s.last_collected_at) {
      if (withinHours(s.last_collected_at, 6)) status = "success";
      else if (withinHours(s.last_collected_at, 24)) status = "warning";
      else status = "critical";
    }
    if (h?.status === "error" || h?.last_error) status = "critical";
    return { ...s, derivedStatus: status };
  });

  // ── Stat card tones ─────────────────────────────────────────────────────
  const alertTone = critCount > 0 ? "red" : openAlertsCount > 0 ? "amber" : "teal";
  const huntTone  = runningCount > 0 ? "amber" : "teal";
  const healthTone = hlStatus === "ok" ? "teal" : hlStatus === "degraded" ? "amber" : hlStatus ? "red" : "ice";

  // ── Copied IoC toast ────────────────────────────────────────────────────
  function copyIoc(value) {
    if (!navigator.clipboard) return;
    navigator.clipboard.writeText(value).then(() => toast && toast("Copied to clipboard", "success"));
  }

  // ── Seconds since last refresh ──────────────────────────────────────────
  const updatedAgo = lastAt
    ? (() => { const s = Math.floor((Date.now() - lastAt) / 1000); return s < 60 ? `${s}s ago` : `${Math.floor(s / 60)}m ago`; })()
    : null;
  void tick;

  // ── Render ───────────────────────────────────────────────────────────────
  return (
    <AdminLayout>
      <div className="portal-page-grid">

        {/* 1. Page header */}
        <PortalPageHeader
          eyebrow="SOC Command Center"
          title="Threat Hunting Overview"
          subtitle="Real-time view of the HUNTER pipeline across all client tenants."
          actions={
            <div style={{ display: "flex", alignItems: "center", gap: ".5rem" }}>
              {updatedAgo && (
                <span className="updated-pill">Updated {updatedAgo}</span>
              )}
              <button
                type="button"
                className={`refresh-pill${autoRefresh ? " is-on" : ""}`}
                onClick={() => setAutoRefresh((v) => !v)}
                aria-label={autoRefresh ? "Disable auto-refresh" : "Enable auto-refresh"}
              >
                <span className="refresh-pill__dot" />
                {autoRefresh ? "Auto · 30s" : "Auto off"}
              </button>
              <button
                type="button"
                className="portal-button portal-button--secondary portal-button--sm"
                onClick={load}
                disabled={loading}
                aria-label="Refresh dashboard"
              >
                {loading ? "Refreshing…" : "Refresh"}
              </button>
            </div>
          }
        />

        {/* 2. KPI Strip */}
        <div className="kpi-strip">
          <button type="button" className="stat-card-btn" onClick={() => navigate("/admin/clients")} aria-label="Go to clients">
            <StatCard
              label="Active Tenants"
              value={loading ? "…" : (totalClients ?? "—")}
              tone="teal"
              detail={loading ? "" : errors.clients ? "Unavailable" : `${activeClients} active / ${inactiveClients} inactive`}
            />
          </button>

          <button type="button" className="stat-card-btn" onClick={() => navigate("/admin/alerts")} aria-label="Go to alerts">
            <StatCard
              label="Open Alerts"
              value={loading ? "…" : (openAlertsCount ?? "—")}
              tone={alertTone}
              detail={loading ? "" : errors.soc ? "Unavailable" : critCount > 0 ? `${critCount} critical` : "No critical alerts"}
            />
          </button>

          <button type="button" className="stat-card-btn" onClick={() => navigate("/admin/hunts")} aria-label="Go to hunts">
            <StatCard
              label="Hunts Running"
              value={loading ? "…" : (runningCount ?? "—")}
              tone={huntTone}
              detail={loading ? "" : errors.runningHunts ? "Unavailable" : `${last24hJobs} jobs in last 24h`}
            />
          </button>

          <button type="button" className="stat-card-btn" onClick={() => navigate("/admin/iocs")} aria-label="Go to IoCs">
            <StatCard
              label="IoCs Tracked"
              value={loading ? "…" : compact(totalIocs)}
              tone="purple"
              detail={loading ? "" : errors.soc ? "Unavailable" : totalIocs != null ? `${compact(totalIocs)} total` : "—"}
            />
          </button>

          <button type="button" className="stat-card-btn" onClick={() => navigate("/admin/platform")} aria-label="Go to platform health">
            <StatCard
              label="Platform Health"
              value={loading ? "…" : (
                <StatusPill tone={healthTone === "teal" ? "success" : healthTone === "amber" ? "warning" : healthTone === "red" ? "critical" : "neutral"}>
                  {hlStatus === "ok" ? "Operational" : hlStatus === "degraded" ? "Degraded" : hlStatus === "critical" ? "Critical" : "Unknown"}
                </StatusPill>
              )}
              tone={healthTone}
              detail={loading ? "" : errors.health ? "Unavailable" : hlChecks ? `${okServices} / ${totalServices} services up` : "—"}
            />
          </button>
        </div>

        {/* 3. Hunting Pipeline — visual centerpiece */}
        <Panel
          title="Hunting Pipeline · Last 24 hours"
          subtitle="Threat intelligence flow across the 7-stage hunt mechanism."
        >
          {loading && !soc ? (
            <LoadingState label={slowLoad ? "Still loading pipeline data…" : "Loading…"} />
          ) : (
            <HuntingPipeline
              jobs={recentJobs}
              totalIocs={totalIocs || 0}
              totalFindings={totalFindings || 0}
              clientList={cl}
              reportList={rp}
            />
          )}
        </Panel>

        {/* 4. Severity chart + Active hunts */}
        <div className="dashboard-grid">
          <Panel title="Alerts by Severity" subtitle="Open alerts across all tenants">
            {loading && !soc ? <LoadingState /> :
             errors.soc ? <ErrorState label="Could not load severity data." detail={errors.soc} onRetry={load} /> :
             <SeverityChart counts={sevCounts} />}
          </Panel>

          <Panel
            title="Active Hunts"
            subtitle="Currently running and recently completed"
            actions={
              <button type="button" className="portal-button portal-button--secondary portal-button--sm" onClick={() => navigate("/admin/hunts")}>
                View all
              </button>
            }
          >
            {loading && !soc ? <LoadingState /> :
             recentJobs.length === 0 ? (
               <EmptyState label="No recent hunts." detail="Launch one from the Hunts page." />
             ) : (
               <DataTable
                 rowKey={(r) => r.id || r.created_at}
                 rows={recentJobs.slice(0, 6)}
                 onRowClick={(row) => navigate(`/admin/hunts/${row.id}`)}
                 columns={[
                   { key: "type",       label: "Type",    render: (v) => JOB_TYPE_LABELS[v] || tc(v) },
                   { key: "status",     label: "Status",  render: (v) => <HuntStatusBadge status={v} /> },
                   { key: "created_at", label: "Started", render: rel },
                   { key: "started_at", label: "Duration", render: (v, row) => duration(v || row.created_at, row.finished_at) },
                 ]}
               />
             )}
          </Panel>
        </div>

        {/* 5. Recent IoCs + Top Correlations */}
        <div className="dashboard-grid">
          <Panel
            title="Latest Indicators of Compromise"
            actions={
              <button type="button" className="portal-button portal-button--secondary portal-button--sm" onClick={() => navigate("/admin/iocs")}>
                View all
              </button>
            }
          >
            {loading && !ic ? <LoadingState /> :
             errors.iocs ? <ErrorState label="Could not load IoCs." detail={errors.iocs} onRetry={load} /> :
             !ic?.length ? <EmptyState label="No indicators yet." detail="IoCs appear here once a hunt extracts them." /> : (
               <DataTable
                 rowKey="id"
                 rows={(ic || []).slice(0, 6)}
                 onRowClick={(row) => navigate(`/admin/iocs/${row.id}`)}
                 columns={[
                   { key: "type",       label: "Type",    render: (v) => <StatusPill tone={iocTypeTone(v)}>{v}</StatusPill> },
                   { key: "value",      label: "Value",   render: (v) => (
                     <button
                       type="button"
                       title={v}
                       style={{ background: "none", border: "none", cursor: "pointer", fontFamily: "IBM Plex Mono", fontSize: ".78rem", color: "var(--teal)", padding: 0, textAlign: "left" }}
                       onClick={(e) => { e.stopPropagation(); copyIoc(v); }}
                     >
                       {truncate(v, 34)}
                     </button>
                   )},
                   { key: "source",     label: "Source",  render: (v) => truncate(v, 18) || "—" },
                   { key: "first_seen", label: "First seen", render: rel },
                 ]}
               />
             )}
          </Panel>

          <Panel
            title="Top Correlations"
            subtitle="Highest-risk IoC ↔ log matches"
            actions={
              <button type="button" className="portal-button portal-button--secondary portal-button--sm" onClick={() => navigate("/admin/correlations")}>
                View all
              </button>
            }
          >
            {loading && !corr ? <LoadingState /> :
             errors.corr ? <ErrorState label="Could not load correlations." detail={errors.corr} onRetry={load} /> :
             !corr?.length ? <EmptyState label="No correlation findings yet." detail="Findings appear after hunts run correlation." /> : (
               <DataTable
                 rowKey="id"
                 rows={[...(corr || [])].sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0)).slice(0, 6)}
                 onRowClick={(row) => navigate(`/admin/correlations/${row.id}`)}
                 columns={[
                   { key: "ioc_value",   label: "IoC",      render: (v) => <span title={v} style={{ fontFamily: "IBM Plex Mono", fontSize: ".76rem" }}>{truncate(v, 22)}</span> },
                   { key: "risk_score",  label: "Risk",     render: (v) => <span className={`risk-pill ${riskClass(v || 0)}`}>{v ?? "—"}</span> },
                   { key: "severity",    label: "Severity", render: (v) => <StatusPill tone={severityTone(v)}>{tc(v)}</StatusPill> },
                   { key: "asset_count", label: "Assets",   render: (v) => v != null ? `${v} asset${v !== 1 ? "s" : ""}` : "—" },
                   { key: "created_at",  label: "Detected", render: rel },
                 ]}
               />
             )}
          </Panel>
        </div>

        {/* 6. Intelligence Sources Health */}
        <Panel
          title="Intelligence Sources Health"
          subtitle="RSS feeds, OSINT, MISP — last poll status"
          actions={
            <button type="button" className="portal-button portal-button--secondary portal-button--sm" onClick={() => navigate("/admin/sources")}>
              View all sources →
            </button>
          }
        >
          {loading && !sr ? <LoadingState /> :
           errors.sources ? <ErrorState label="Could not load sources." detail={errors.sources} onRetry={load} /> :
           !sourcesWithHealth.length ? <EmptyState label="No intelligence sources configured." detail="Add RSS feeds or OSINT sources to populate this table." /> : (
             <DataTable
               rowKey="id"
               rows={sourcesWithHealth}
               onRowClick={(row) => navigate(`/admin/sources/${row.id}`)}
               columns={[
                 { key: "name",              label: "Source",       render: (v) => <span style={{ fontWeight: 600 }}>{v}</span> },
                 { key: "source_type",       label: "Type",         render: (v) => tc(v) },
                 { key: "last_collected_at", label: "Last poll",    render: (v) => v ? rel(v) : <span style={{ color: "var(--text-3)" }}>Never</span> },
                 { key: "derivedStatus",     label: "Status",       render: (v) => (
                   <StatusPill tone={v === "success" ? "success" : v === "warning" ? "warning" : v === "critical" ? "critical" : "neutral"}>
                     {v === "success" ? "OK" : v === "warning" ? "Stale" : v === "critical" ? "Error" : "Unknown"}
                   </StatusPill>
                 )},
                 { key: "is_active", label: "Active", render: (v) => <StatusPill tone={v ? "success" : "neutral"}>{v ? "Yes" : "No"}</StatusPill> },
               ]}
             />
           )}
        </Panel>

        {/* 7. Reports awaiting review + Platform snapshot */}
        <div className="dashboard-grid">
          <Panel
            title={
              <span>
                {awaitingReview.length > 0 && (
                  <span style={{ display: "inline-block", width: 8, height: 8, borderRadius: "50%", background: "var(--red)", marginRight: ".5rem", verticalAlign: "middle" }} />
                )}
                Reports Awaiting Review
              </span>
            }
            actions={
              <button type="button" className="portal-button portal-button--primary portal-button--sm" onClick={() => navigate("/admin/reports")}>
                Review reports
              </button>
            }
          >
            {loading && !rp ? <LoadingState /> :
             errors.reports ? <ErrorState label="Could not load reports." detail={errors.reports} onRetry={load} /> :
             awaitingReview.length === 0 ? <EmptyState label="No reports pending review." /> : (
               <DataTable
                 rowKey="id"
                 rows={awaitingReview.slice(0, 6)}
                 onRowClick={(row) => navigate(`/admin/reports/${row.id}`)}
                 columns={[
                   { key: "title",      label: "Title",     render: (v) => truncate(v || "Untitled", 32) },
                   { key: "client_id",  label: "Client",    render: (v) => clientMap[v] || v || "—" },
                   { key: "created_at", label: "Generated", render: rel },
                   { key: "severity",   label: "Severity",  render: (v) => v ? <StatusPill tone={severityTone(v)}>{tc(v)}</StatusPill> : <span style={{ color: "var(--text-3)" }}>—</span> },
                 ]}
               />
             )}
          </Panel>

          <Panel
            title="Platform Health Snapshot"
            actions={
              <button type="button" className="portal-button portal-button--secondary portal-button--sm" onClick={() => navigate("/admin/platform")}>
                Open observability →
              </button>
            }
          >
            {loading && !obs ? <LoadingState /> : (
              <>
                <div className="mini-metric-grid">
                  {miniMetrics.length > 0 ? miniMetrics.map((m) => (
                    <div key={m.key} className="mini-metric">
                      <div className="mini-metric__label">
                        <span className={`mini-metric__dot ${metricDot(m.status)}`} />
                        {m.label}
                      </div>
                      <div className="mini-metric__value">
                        {m.value != null ? String(m.value) : "—"}
                        {m.unit && m.unit !== "boolean" && <small>{m.unit}</small>}
                      </div>
                    </div>
                  )) : (
                    [{ key: "backend", label: "Backend" }, { key: "api", label: "API" }, { key: "cpu", label: "CPU" }, { key: "mem", label: "Memory" }].map((m) => (
                      <div key={m.key} className="mini-metric">
                        <div className="mini-metric__label"><span className={`mini-metric__dot ${errors.obs ? "is-err" : "is-warn"}`} />{m.label}</div>
                        <div className="mini-metric__value">—</div>
                      </div>
                    ))
                  )}
                </div>
                {hlChecks && <ServicesPills checks={hlChecks} />}
                {!hlChecks && errors.health && (
                  <div style={{ fontSize: ".75rem", color: "var(--text-3)", marginTop: ".5rem" }}>Service status unavailable.</div>
                )}
              </>
            )}
          </Panel>
        </div>

        {/* 8. Activity feed — hidden if empty */}
        {audit && audit.length > 0 && (
          <Panel title="Recent Activity" subtitle="Last 10 audit events">
            <ActivityFeed events={audit} />
          </Panel>
        )}

      </div>
    </AdminLayout>
  );
}
