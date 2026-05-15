import React, { useCallback, useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  PieChart, Pie, Cell, Tooltip, ResponsiveContainer,
  BarChart, Bar, XAxis, YAxis, CartesianGrid,
  AreaChart, Area,
} from "recharts";
import AdminLayout from "../../components/layouts/AdminLayout";
import {
  DataTable, EmptyState, ErrorState, Icon, LoadingState,
  Panel, PortalPageHeader, StatCard, StatusPill, useToast,
} from "../../components/PortalShell";
import HuntStatusBadge from "../../components/hunts/HuntStatusBadge";
import { alerts }       from "../../services/alertsApi";
import { clients }      from "../../services/clientsApi";
import { correlations } from "../../services/correlationApi";
import { dashboards }   from "../../services/dashboardsApi";
import { health }       from "../../services/healthApi";
import { hunting }      from "../../services/huntsApi";
import { iocs }         from "../../services/iocsApi";
import { platform }     from "../../services/platformApi";
import { reports }      from "../../services/reportsApi";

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
// ── Sub-component: Hunting Pipeline ─────────────────────────────────────────
const PIPELINE_STAGES = [
  { id: "collection",   label: "Collection",        icon: "collections", sub: "articles ingested" },
  { id: "nlp",          label: "NLP Analysis",      icon: "search",      sub: "docs classified" },
  { id: "ioc",          label: "IoC Extraction",    icon: "iocs",        sub: "indicators stored" },
  { id: "integration",  label: "Client Integration",icon: "clients",     sub: "tenants connected" },
  { id: "correlation",  label: "Correlation",       icon: "jobs",        sub: "IoC ↔ log matches" },
  { id: "restitution",  label: "Restitution",       icon: "reports",     sub: "reports generated" },
];

function HuntingPipeline({ jobs, totalIocs, totalFindings, clientList, reportList }) {
  const j = jobs || [];

  const collJobs   = j.filter((x) => x.type === "collection" && within24h(x.created_at));
  const nlpJobs    = j.filter((x) => x.status === "success" && within24h(x.created_at) && (x.type === "nlp" || x.nlp_ran));
  const huntJobs   = j.filter((x) => x.type === "full_hunt" && within24h(x.created_at));
  const activeClients = (clientList || []).filter((c) => c.is_active && c.connection_type);
  const readyReports  = (reportList || []).filter(
    (r) => (r.status === "ready" || r.review_status === "generated") && withinHours(r.created_at, 168)
  );

  const counts = [
    collJobs.length,
    nlpJobs.length,
    totalIocs != null ? totalIocs : 0,
    activeClients.length,
    totalFindings != null ? totalFindings : 0,
    readyReports.length,
  ];

  const recentActivity = [
    collJobs.some((x) => withinHours(x.created_at, 0.083)),
    nlpJobs.some((x) => withinHours(x.created_at, 0.083)),
    totalIocs > 0,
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

// ── IoC chart colours ────────────────────────────────────────────────────────
const IOC_TYPE_COLORS = {
  ip:       "#00d4aa",
  domain:   "#4a9eff",
  url:      "#f59e0b",
  cve:      "#ef4444",
  md5:      "#a855f7",
  sha1:     "#7c3aed",
  sha256:   "#6366f1",
  email:    "#22c55e",
  filename: "#64748b",
};
const IOC_TYPE_LABELS = {
  ip: "IP", domain: "Domain", url: "URL", cve: "CVE",
  md5: "MD5", sha1: "SHA-1", sha256: "SHA-256", email: "Email", filename: "Filename",
};
const SOURCE_LABELS = {
  rss: "RSS Feeds", otx: "AlienVault OTX", nvd: "NVD / CVEs",
  circl: "CIRCL", abuse_ch: "Abuse.ch", manual: "Manual",
  secureworks: "Secureworks", wazuh: "Wazuh",
};
const IOC_SEV_COLORS = {
  critical: "#ef4444", high: "#f59e0b", medium: "#4a9eff", low: "#00d4aa", info: "#64748b",
};

const CHART_TOOLTIP_STYLE = {
  backgroundColor: "var(--bg-card, #1a2332)",
  border: "1px solid var(--border, #2a3a4a)",
  borderRadius: "8px",
  color: "var(--text-1, #e2e8f0)",
  fontSize: "12px",
  padding: "8px 12px",
};

// ── IoC by Type donut ────────────────────────────────────────────────────────
function IocTypeDonut({ byType }) {
  if (!byType || !Object.keys(byType).length) return <EmptyState label="No IoC data yet." />;
  const total = Object.values(byType).reduce((s, v) => s + v, 0);
  const data = Object.entries(byType)
    .filter(([, v]) => v > 0)
    .sort(([, a], [, b]) => b - a)
    .map(([k, v]) => ({ name: IOC_TYPE_LABELS[k] || k.toUpperCase(), value: v, key: k }));

  return (
    <div style={{ display: "flex", alignItems: "center", gap: "1.5rem" }}>
      <div style={{ flexShrink: 0, width: 160, height: 160 }}>
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie
              data={data}
              cx="50%" cy="50%"
              innerRadius={48} outerRadius={72}
              paddingAngle={2}
              dataKey="value"
              strokeWidth={0}
            >
              {data.map((entry) => (
                <Cell key={entry.key} fill={IOC_TYPE_COLORS[entry.key] || "#64748b"} />
              ))}
            </Pie>
            <Tooltip
              contentStyle={CHART_TOOLTIP_STYLE}
              formatter={(v, name) => [`${v} (${Math.round((v / total) * 100)}%)`, name]}
            />
          </PieChart>
        </ResponsiveContainer>
      </div>
      <div style={{ flex: 1, display: "flex", flexDirection: "column", gap: ".45rem" }}>
        {data.map((entry) => {
          const pct = Math.round((entry.value / total) * 100);
          return (
            <div key={entry.key} style={{ display: "flex", alignItems: "center", gap: ".5rem" }}>
              <div style={{ width: 8, height: 8, borderRadius: "50%", background: IOC_TYPE_COLORS[entry.key] || "#64748b", flexShrink: 0 }} />
              <div style={{ width: 52, fontSize: ".7rem", fontWeight: 700, color: "var(--text-1)", letterSpacing: ".04em" }}>
                {IOC_TYPE_LABELS[entry.key] || entry.key.toUpperCase()}
              </div>
              <div style={{ flex: 1, height: 4, background: "var(--bg-input, #0d1824)", borderRadius: 2, overflow: "hidden" }}>
                <div style={{ height: "100%", width: `${pct}%`, background: IOC_TYPE_COLORS[entry.key] || "#64748b", borderRadius: 2, transition: "width .4s" }} />
              </div>
              <div style={{ width: 36, textAlign: "right", fontSize: ".72rem", fontWeight: 700, color: "var(--text-1)", flexShrink: 0 }}>{entry.value}</div>
              <div style={{ width: 32, textAlign: "right", fontSize: ".68rem", color: "var(--text-3)", flexShrink: 0 }}>{pct}%</div>
            </div>
          );
        })}
        <div style={{ borderTop: "1px solid var(--border)", marginTop: ".2rem", paddingTop: ".4rem", display: "flex", justifyContent: "space-between", fontSize: ".7rem", color: "var(--text-3)" }}>
          <span>Total IoCs</span>
          <span style={{ fontWeight: 700, color: "var(--text-1)" }}>{total.toLocaleString()}</span>
        </div>
      </div>
    </div>
  );
}

// ── IoC Severity breakdown (for IoCs, not alerts) ────────────────────────────
function IocSeverityBars({ bySeverity }) {
  if (!bySeverity) return <EmptyState label="No severity data." />;
  const order = ["critical", "high", "medium", "low", "info"];
  const total = order.reduce((s, k) => s + (bySeverity[k] || 0), 0);
  if (total === 0) return <EmptyState label="No IoCs with severity ratings yet." />;
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: ".55rem" }}>
      {order.map((sev) => {
        const val = bySeverity[sev] || 0;
        const pct = total > 0 ? Math.round((val / total) * 100) : 0;
        return (
          <div key={sev} style={{ display: "flex", alignItems: "center", gap: ".65rem" }}>
            <div style={{ width: 56, fontSize: ".7rem", fontWeight: 700, color: IOC_SEV_COLORS[sev], textTransform: "uppercase", letterSpacing: ".06em", flexShrink: 0 }}>{sev}</div>
            <div style={{ flex: 1, height: 6, background: "var(--bg-input, #0d1824)", borderRadius: 3, overflow: "hidden" }}>
              <div style={{ height: "100%", width: `${pct}%`, background: IOC_SEV_COLORS[sev], borderRadius: 3, transition: "width .5s" }} />
            </div>
            <div style={{ width: 38, textAlign: "right", fontSize: ".75rem", fontWeight: 700, color: "var(--text-1)", flexShrink: 0 }}>{val}</div>
            <div style={{ width: 32, textAlign: "right", fontSize: ".68rem", color: "var(--text-3)", flexShrink: 0 }}>{pct}%</div>
          </div>
        );
      })}
      <div style={{ borderTop: "1px solid var(--border)", marginTop: ".2rem", paddingTop: ".4rem", display: "flex", justifyContent: "space-between", fontSize: ".7rem", color: "var(--text-3)" }}>
        <span>Total rated</span>
        <span style={{ fontWeight: 700, color: "var(--text-1)" }}>{total.toLocaleString()}</span>
      </div>
    </div>
  );
}

// ── CTI Source feed bars ─────────────────────────────────────────────────────
function SourceFeedBars({ bySource }) {
  if (!bySource || !Object.keys(bySource).length) return <EmptyState label="No source data yet." />;
  const entries = Object.entries(bySource).sort(([, a], [, b]) => b - a).slice(0, 8);
  const max = entries[0]?.[1] || 1;
  const colors = ["#00d4aa", "#4a9eff", "#a855f7", "#f59e0b", "#ef4444", "#22c55e", "#6366f1", "#64748b"];
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: ".5rem" }}>
      {entries.map(([src, count], i) => {
        const pct = Math.round((count / max) * 100);
        return (
          <div key={src} style={{ display: "flex", alignItems: "center", gap: ".65rem" }}>
            <div style={{ width: 96, fontSize: ".7rem", fontWeight: 600, color: "var(--text-2, #94a3b8)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", flexShrink: 0 }}>
              {SOURCE_LABELS[src] || src}
            </div>
            <div style={{ flex: 1, height: 6, background: "var(--bg-input, #0d1824)", borderRadius: 3, overflow: "hidden" }}>
              <div style={{ height: "100%", width: `${pct}%`, background: colors[i % colors.length], borderRadius: 3, transition: "width .5s" }} />
            </div>
            <div style={{ width: 44, textAlign: "right", fontSize: ".75rem", fontWeight: 700, color: "var(--text-1)", flexShrink: 0 }}>{count.toLocaleString()}</div>
          </div>
        );
      })}
    </div>
  );
}

// ── Daily IoC trend area chart ────────────────────────────────────────────────
function IocTrendChart({ dailyTrend }) {
  if (!dailyTrend?.length) return <EmptyState label="No trend data." />;
  return (
    <ResponsiveContainer width="100%" height={110}>
      <AreaChart data={dailyTrend} margin={{ top: 4, right: 4, left: -20, bottom: 0 }}>
        <defs>
          <linearGradient id="tealGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="5%" stopColor="#00d4aa" stopOpacity={0.35} />
            <stop offset="95%" stopColor="#00d4aa" stopOpacity={0} />
          </linearGradient>
        </defs>
        <CartesianGrid strokeDasharray="3 3" stroke="var(--border, #2a3a4a)" vertical={false} />
        <XAxis dataKey="date" tick={{ fontSize: 10, fill: "var(--text-3, #64748b)" }} axisLine={false} tickLine={false} />
        <YAxis tick={{ fontSize: 10, fill: "var(--text-3, #64748b)" }} axisLine={false} tickLine={false} />
        <Tooltip contentStyle={CHART_TOOLTIP_STYLE} formatter={(v) => [v, "IoCs collected"]} />
        <Area type="monotone" dataKey="count" stroke="#00d4aa" strokeWidth={2} fill="url(#tealGrad)" dot={false} activeDot={{ r: 4, fill: "#00d4aa" }} />
      </AreaChart>
    </ResponsiveContainer>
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

    const [soc, oa, rh, cl, rp, hl, ic, co, is_] = await Promise.all([
      safe(dashboards.soc(),                   "soc"),
      safe(alerts.list({ status: "open" }),    "alerts"),
      safe(hunting.list({ status: "running" }),"runningHunts"),
      safe(clients.list(),                     "clients"),
      safe(reports.list(),                     "reports"),
      safe(health.deep(),                      "health"),
      safe(iocs.list({ limit: 6 }),            "iocs"),
      safe(correlations.list({ limit: 6 }),    "corr"),
      safe(dashboards.iocStats(),              "iocStats"),
    ]);

    clearTimeout(slowTimer.current);
    setData({ soc, openAlerts: oa, runningHunts: rh, clients: cl, reports: rp,
              health: hl, iocs: ic, corr: co, iocStats: is_ });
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
          health: hl, iocs: ic, corr, iocStats } = data;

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

  const clientMap       = (cl || []).reduce((m, c) => { m[c.id] = c.name; return m; }, {});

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

        {/* 4. IoC Intelligence — type donut + severity + sources + trend */}
        <div style={{ marginBottom: ".25rem" }}>
          <div style={{ fontSize: ".65rem", fontWeight: 700, letterSpacing: ".12em", textTransform: "uppercase", color: "var(--text-3)", marginBottom: ".75rem" }}>
            IoC &amp; Feed Analysis
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: "1rem" }}>

            <Panel title="IoC by Type" subtitle="Distribution across all sources">
              {loading && !iocStats
                ? <LoadingState />
                : errors.iocStats
                  ? <ErrorState label="Could not load IoC stats." detail={errors.iocStats} onRetry={load} />
                  : <IocTypeDonut byType={iocStats?.by_type} />}
            </Panel>

            <Panel title="Severity Breakdown" subtitle="IoC risk levels in DB">
              {loading && !iocStats
                ? <LoadingState />
                : errors.iocStats
                  ? <ErrorState label="Could not load severity data." detail={errors.iocStats} onRetry={load} />
                  : <IocSeverityBars bySeverity={iocStats?.by_severity} />}
            </Panel>

            <Panel title="CTI Source Feeds" subtitle="IoCs ingested per feed">
              {loading && !iocStats
                ? <LoadingState />
                : errors.iocStats
                  ? <ErrorState label="Could not load source data." detail={errors.iocStats} onRetry={load} />
                  : <SourceFeedBars bySource={iocStats?.by_source} />}
            </Panel>

          </div>

          <div style={{ marginTop: "1rem" }}>
            <Panel title="IoC Collection Trend" subtitle="New indicators ingested per day — last 7 days">
              {loading && !iocStats
                ? <LoadingState />
                : errors.iocStats
                  ? <ErrorState label="Could not load trend." detail={errors.iocStats} onRetry={load} />
                  : <IocTrendChart dailyTrend={iocStats?.daily_trend} />}
            </Panel>
          </div>
        </div>

        {/* 6. Severity chart + Active hunts */}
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

        {/* 7. Reports awaiting review */}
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

      </div>
    </AdminLayout>
  );
}
