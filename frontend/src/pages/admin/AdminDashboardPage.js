import React, { useCallback, useEffect, useState } from "react";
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
import { alerts }       from "../../api/alertsApi";
import { clients }      from "../../api/clientsApi";
import { correlations } from "../../api/correlationApi";
import { dashboards }   from "../../api/dashboardsApi";
import { health }       from "../../api/healthApi";
import { hunting }      from "../../api/huntsApi";
import { iocs }         from "../../api/iocsApi";
import { platform }     from "../../api/platformApi";
import { reports }      from "../../api/reportsApi";

// ── Constants ────────────────────────────────────────────────────────────────
// Two refresh tiers: volatile data (counts, hunts, IoCs, correlations, stats)
// refreshes silently every LIVE_MS for a near-live feel; expensive / slow-moving
// data (deep health probe, client list, reports) refreshes on SLOW_MS so the
// deep health check is not hammered every few seconds.
const LIVE_MS = 5000;
const SLOW_MS = 30000;

const JOB_TYPE_LABELS = {
  full_hunt: "Full Hunt", collection: "Collection",
  nlp: "NLP", correlation: "Correlation", report_gen: "Report",
};

const SEV_ORDER   = ["critical", "high", "medium", "low", "info"];

// ── Premium cyber color system ────────────────────────────────────────────────
// Each entry: bright (label / dot / line) + from/to (gradient start→end)
const SEV_COLORS = {
  critical: "#ef4444",
  high:     "#f59e0b",
  medium:   "#3b82f6",
  low:      "#14b8a6",
  info:     "#64748b",
};
const SEV_BG = {
  critical: "rgba(239,68,68,.1)",
  high:     "rgba(245,158,11,.1)",
  medium:   "rgba(59,130,246,.1)",
  low:      "rgba(20,184,166,.1)",
  info:     "rgba(100,116,139,.08)",
};
const SEV_GRADIENT = {
  critical: { from: "#7f1d1d", to: "#ef4444" },
  high:     { from: "#78350f", to: "#f59e0b" },
  medium:   { from: "#1e3a8a", to: "#3b82f6" },
  low:      { from: "#134e4a", to: "#14b8a6" },
  info:     { from: "#1e293b", to: "#64748b" },
};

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
  { id: "correlation",  label: "Correlation",       icon: "jobs",        sub: "findings raised" },
  { id: "restitution",  label: "Restitution",       icon: "reports",     sub: "reports generated" },
];

function HuntingPipeline({ hunt }) {
  // Every stage is derived from THIS hunt's result_summary so the pipeline
  // reflects the actual run. (Previously it mixed per-hunt counters with global
  // DB counts and read the wrong tables — Collection/NLP came from a running
  // hunt whose result_summary is empty until it finishes, Correlation read
  // correlation_findings instead of alerts, Restitution had a status
  // case-mismatch — so it showed 0 even on a successful hunt.)
  // result_summary is written when the hunt completes, so a still-running hunt
  // shows "…" with the flow animated, then fills in on completion and persists.
  const rs = (hunt && hunt.result_summary) || {};
  const running = !!hunt && (hunt.status === "running" || hunt.status === "pending");
  const n = (v) => (typeof v === "number" && v > 0 ? v : 0);
  const reportDone = Boolean(rs.report_ready || rs.report_id);

  const counts = [
    n(rs.items_processed),   // 01 Collection      — articles ingested
    n(rs.items_processed),   // 02 NLP Analysis    — docs classified (a full hunt classifies all collected items)
    n(rs.iocs_extracted),    // 03 IoC Extraction  — indicators stored
    n(rs.logs_ingested),     // 04 Client Integration — client log records pulled from the integration
    n(rs.correlation_findings_created) + n(rs.pattern_findings_created),    // 05 Correlation — all real correlation findings (IoC + MITRE + identity + pattern), NOT alerts
    reportDone ? 1 : 0,      // 06 Restitution     — report generated
  ];

  return (
    <div className="pipeline-row">
      {PIPELINE_STAGES.map((stage, i) => {
        const count  = counts[i];
        const active = count > 0;
        const flowing = running;
        return (
          <React.Fragment key={stage.id}>
            <div className={`pipeline-stage${active ? " is-active" : " is-dim"}`}>
              <span className="pipeline-stage__num">{String(i + 1).padStart(2, "0")}</span>
              <span className="pipeline-stage__icon">
                <Icon name={stage.icon} size={22} color={active ? "var(--teal)" : "var(--text-3)"} />
              </span>
              <div className="pipeline-stage__label">{stage.label}</div>
              <div className="pipeline-stage__value">{running && count === 0 ? "…" : compact(count)}</div>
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
    <div style={{ display: "flex", flexDirection: "column", gap: ".65rem" }}>
      {SEV_ORDER.map((sev) => {
        const val = counts[sev] || 0;
        const pct = total > 0 ? Math.round((val / total) * 100) : 0;
        const { from, to } = SEV_GRADIENT[sev];
        return (
          <div key={sev} style={{ display: "flex", alignItems: "center", gap: ".75rem" }}>
            <div style={{ width: 58, fontSize: ".7rem", fontWeight: 700, color: SEV_COLORS[sev], textTransform: "uppercase", letterSpacing: ".07em", flexShrink: 0 }}>
              {sev}
            </div>
            <div style={{ flex: 1, height: 7, background: "rgba(255,255,255,.04)", borderRadius: 4, overflow: "hidden", boxShadow: "inset 0 1px 2px rgba(0,0,0,.3)" }}>
              <div style={{
                height: "100%", width: `${pct}%`,
                background: `linear-gradient(90deg, ${from}, ${to})`,
                borderRadius: 4,
                transition: "width .45s cubic-bezier(.4,0,.2,1)",
                boxShadow: pct > 0 ? `0 0 8px ${to}55` : "none",
              }} />
            </div>
            <div style={{ width: 36, textAlign: "right", fontSize: ".78rem", fontWeight: 700, color: "var(--text-1)", flexShrink: 0 }}>{val}</div>
            <div style={{ width: 34, textAlign: "right", fontSize: ".7rem", color: "var(--text-3)", flexShrink: 0 }}>{pct}%</div>
          </div>
        );
      })}
      <div style={{ borderTop: "1px solid rgba(255,255,255,.06)", marginTop: ".25rem", paddingTop: ".5rem", display: "flex", justifyContent: "space-between", fontSize: ".72rem", color: "var(--text-3)" }}>
        <span>Total open</span>
        <span style={{ fontWeight: 700, color: "var(--text-1)" }}>{total}</span>
      </div>
    </div>
  );
}

// ── IoC chart colours ────────────────────────────────────────────────────────
// Coordinated cyber palette: each type owns a consistent hue family
const IOC_TYPE_GRADIENT = {
  ip:       { from: "#0e7490", to: "#22d3ee" },  // teal / turquoise
  domain:   { from: "#1e40af", to: "#60a5fa" },  // blue
  url:      { from: "#92400e", to: "#fbbf24" },  // warm amber / gold
  cve:      { from: "#991b1b", to: "#f87171" },  // danger red / coral
  md5:      { from: "#6d28d9", to: "#c084fc" },  // violet
  sha256:   { from: "#3730a3", to: "#818cf8" },  // indigo
  sha1:     { from: "#5b21b6", to: "#a78bfa" },  // purple
  email:    { from: "#065f46", to: "#34d399" },  // emerald
  filename: { from: "#1e293b", to: "#475569" },  // steel gray
};
const IOC_TYPE_COLORS = Object.fromEntries(
  Object.entries(IOC_TYPE_GRADIENT).map(([k, g]) => [k, g.to])
);
const IOC_TYPE_LABELS = {
  ip: "IP", domain: "Domain", url: "URL", cve: "CVE",
  md5: "MD5", sha1: "SHA-1", sha256: "SHA-256", email: "Email", filename: "Filename",
};

// CTI source semantic colours — stable across reorderings
const SOURCE_GRADIENT = {
  abuse_ch:    { from: "#0e7490", to: "#22d3ee" },  // teal / cyan
  rss:         { from: "#1e40af", to: "#60a5fa" },  // blue
  otx:         { from: "#6d28d9", to: "#c084fc" },  // violet
  nvd:         { from: "#92400e", to: "#fbbf24" },  // amber
  circl:       { from: "#881337", to: "#fb7185" },  // coral / rose
  secureworks: { from: "#7f1d1d", to: "#f87171" },  // red
  manual:      { from: "#1e293b", to: "#475569" },  // neutral
  wazuh:       { from: "#065f46", to: "#34d399" },  // emerald
};
const SOURCE_COLORS = Object.fromEntries(
  Object.entries(SOURCE_GRADIENT).map(([k, g]) => [k, g.to])
);
const SOURCE_LABELS = {
  rss: "RSS Feeds", otx: "AlienVault OTX", nvd: "NVD / CVEs",
  circl: "CIRCL", abuse_ch: "Abuse.ch", manual: "Manual",
  secureworks: "Secureworks", wazuh: "Wazuh",
};

// IoC severity reuses the main semantic palette for consistency
const IOC_SEV_COLORS    = SEV_COLORS;
const IOC_SEV_GRADIENT  = SEV_GRADIENT;

// Shared tooltip skin — dark glass with teal accent border
const CHART_TOOLTIP_STYLE = {
  backgroundColor: "#0a0f1a",
  border: "1px solid rgba(34,211,238,.18)",
  borderRadius: "8px",
  color: "#e2e8f0",
  fontSize: "12px",
  padding: "8px 12px",
  boxShadow: "0 8px 32px rgba(0,0,0,.55)",
};
const CHART_LABEL_STYLE = { color: "#64748b", fontWeight: 600 };
const CHART_ITEM_STYLE  = { color: "#e2e8f0", fontWeight: 700 };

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
            <defs>
              {Object.entries(IOC_TYPE_GRADIENT).map(([key, { from, to }]) => (
                <linearGradient key={key} id={`ioc-grad-${key}`} x1="0" y1="0" x2="1" y2="1">
                  <stop offset="0%" stopColor={to} stopOpacity={0.95} />
                  <stop offset="100%" stopColor={from} stopOpacity={1} />
                </linearGradient>
              ))}
            </defs>
            <Pie
              data={data}
              cx="50%" cy="50%"
              innerRadius={50} outerRadius={74}
              paddingAngle={2}
              dataKey="value"
              stroke="rgba(8,14,28,.7)"
              strokeWidth={1.5}
            >
              {data.map((entry) => (
                <Cell
                  key={entry.key}
                  fill={`url(#ioc-grad-${entry.key})`}
                />
              ))}
            </Pie>
            <Tooltip
              contentStyle={CHART_TOOLTIP_STYLE}
              labelStyle={CHART_LABEL_STYLE}
              itemStyle={CHART_ITEM_STYLE}
              formatter={(v, name) => [`${v.toLocaleString()} · ${Math.round((v / total) * 100)}%`, name]}
            />
          </PieChart>
        </ResponsiveContainer>
      </div>
      <div style={{ flex: 1, display: "flex", flexDirection: "column", gap: ".5rem" }}>
        {data.map((entry) => {
          const pct = Math.round((entry.value / total) * 100);
          const grad = IOC_TYPE_GRADIENT[entry.key] || { from: "#1e293b", to: "#475569" };
          return (
            <div key={entry.key} style={{ display: "flex", alignItems: "center", gap: ".5rem" }}>
              <div style={{
                width: 8, height: 8, borderRadius: "50%",
                background: `linear-gradient(135deg, ${grad.to}, ${grad.from})`,
                flexShrink: 0,
                boxShadow: `0 0 4px ${grad.to}88`,
              }} />
              <div style={{ width: 52, fontSize: ".7rem", fontWeight: 700, color: "var(--text-1)", letterSpacing: ".04em" }}>
                {IOC_TYPE_LABELS[entry.key] || entry.key.toUpperCase()}
              </div>
              <div style={{ flex: 1, height: 5, background: "rgba(255,255,255,.04)", borderRadius: 3, overflow: "hidden", boxShadow: "inset 0 1px 2px rgba(0,0,0,.25)" }}>
                <div style={{
                  height: "100%", width: `${pct}%`,
                  background: `linear-gradient(90deg, ${grad.from}, ${grad.to})`,
                  borderRadius: 3,
                  transition: "width .45s cubic-bezier(.4,0,.2,1)",
                }} />
              </div>
              <div style={{ width: 36, textAlign: "right", fontSize: ".72rem", fontWeight: 700, color: "var(--text-1)", flexShrink: 0 }}>{entry.value.toLocaleString()}</div>
              <div style={{ width: 32, textAlign: "right", fontSize: ".68rem", color: "var(--text-3)", flexShrink: 0 }}>{pct}%</div>
            </div>
          );
        })}
        <div style={{ borderTop: "1px solid rgba(255,255,255,.06)", marginTop: ".2rem", paddingTop: ".4rem", display: "flex", justifyContent: "space-between", fontSize: ".7rem", color: "var(--text-3)" }}>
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
    <div style={{ display: "flex", flexDirection: "column", gap: ".6rem" }}>
      {order.map((sev) => {
        const val = bySeverity[sev] || 0;
        const pct = total > 0 ? Math.round((val / total) * 100) : 0;
        const { from, to } = IOC_SEV_GRADIENT[sev];
        return (
          <div key={sev} style={{ display: "flex", alignItems: "center", gap: ".65rem" }}>
            <div style={{ width: 56, fontSize: ".7rem", fontWeight: 700, color: IOC_SEV_COLORS[sev], textTransform: "uppercase", letterSpacing: ".07em", flexShrink: 0 }}>{sev}</div>
            <div style={{ flex: 1, height: 7, background: "rgba(255,255,255,.04)", borderRadius: 4, overflow: "hidden", boxShadow: "inset 0 1px 2px rgba(0,0,0,.3)" }}>
              <div style={{
                height: "100%", width: `${pct}%`,
                background: `linear-gradient(90deg, ${from}, ${to})`,
                borderRadius: 4,
                transition: "width .45s cubic-bezier(.4,0,.2,1)",
                boxShadow: pct > 0 ? `0 0 8px ${to}55` : "none",
              }} />
            </div>
            <div style={{ width: 38, textAlign: "right", fontSize: ".75rem", fontWeight: 700, color: "var(--text-1)", flexShrink: 0 }}>{val.toLocaleString()}</div>
            <div style={{ width: 32, textAlign: "right", fontSize: ".68rem", color: "var(--text-3)", flexShrink: 0 }}>{pct}%</div>
          </div>
        );
      })}
      <div style={{ borderTop: "1px solid rgba(255,255,255,.06)", marginTop: ".2rem", paddingTop: ".4rem", display: "flex", justifyContent: "space-between", fontSize: ".7rem", color: "var(--text-3)" }}>
        <span>Total rated</span>
        <span style={{ fontWeight: 700, color: "var(--text-1)" }}>{total.toLocaleString()}</span>
      </div>
    </div>
  );
}

// ── CTI Source feed bars ─────────────────────────────────────────────────────
// Fallback gradient for sources not in the semantic map
const _FALLBACK_GRADS = [
  { from: "#0e7490", to: "#22d3ee" }, { from: "#1e40af", to: "#60a5fa" },
  { from: "#6d28d9", to: "#c084fc" }, { from: "#92400e", to: "#fbbf24" },
  { from: "#881337", to: "#fb7185" }, { from: "#065f46", to: "#34d399" },
  { from: "#3730a3", to: "#818cf8" }, { from: "#1e293b", to: "#475569" },
];

function SourceFeedBars({ bySource }) {
  if (!bySource || !Object.keys(bySource).length) return <EmptyState label="No source data yet." />;
  const entries = Object.entries(bySource).sort(([, a], [, b]) => b - a).slice(0, 8);
  const max = entries[0]?.[1] || 1;
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: ".55rem" }}>
      {entries.map(([src, count], i) => {
        const pct = Math.round((count / max) * 100);
        const grad = SOURCE_GRADIENT[src] || _FALLBACK_GRADS[i % _FALLBACK_GRADS.length];
        return (
          <div key={src} style={{ display: "flex", alignItems: "center", gap: ".65rem" }}>
            <div style={{ width: 98, fontSize: ".7rem", fontWeight: 600, color: "var(--text-2, #94a3b8)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", flexShrink: 0 }}>
              {SOURCE_LABELS[src] || src}
            </div>
            <div style={{ flex: 1, height: 7, background: "rgba(255,255,255,.04)", borderRadius: 4, overflow: "hidden", boxShadow: "inset 0 1px 2px rgba(0,0,0,.3)" }}>
              <div style={{
                height: "100%", width: `${pct}%`,
                background: `linear-gradient(90deg, ${grad.from}, ${grad.to})`,
                borderRadius: 4,
                transition: "width .45s cubic-bezier(.4,0,.2,1)",
                boxShadow: pct > 0 ? `0 0 6px ${grad.to}44` : "none",
              }} />
            </div>
            <div style={{ width: 48, textAlign: "right", fontSize: ".75rem", fontWeight: 700, color: "var(--text-1)", flexShrink: 0 }}>{count.toLocaleString()}</div>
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
    <ResponsiveContainer width="100%" height={120}>
      <AreaChart data={dailyTrend} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
        <defs>
          {/* Area fill — teal-to-transparent */}
          <linearGradient id="trendAreaFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%"   stopColor="#22d3ee" stopOpacity={0.28} />
            <stop offset="60%"  stopColor="#0891b2" stopOpacity={0.08} />
            <stop offset="100%" stopColor="#22d3ee" stopOpacity={0} />
          </linearGradient>
          {/* Glow line — wider, very low opacity */}
          <filter id="lineGlow" x="-20%" y="-100%" width="140%" height="300%">
            <feGaussianBlur stdDeviation="3" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>
        <CartesianGrid
          strokeDasharray="3 6"
          stroke="rgba(255,255,255,.04)"
          vertical={false}
        />
        <XAxis
          dataKey="date"
          tick={{ fontSize: 10, fill: "#475569" }}
          axisLine={false}
          tickLine={false}
        />
        <YAxis
          tick={{ fontSize: 10, fill: "#475569" }}
          axisLine={false}
          tickLine={false}
          width={28}
        />
        <Tooltip
          contentStyle={CHART_TOOLTIP_STYLE}
          labelStyle={CHART_LABEL_STYLE}
          itemStyle={CHART_ITEM_STYLE}
          formatter={(v) => [v.toLocaleString(), "IoCs collected"]}
          cursor={{ stroke: "rgba(34,211,238,.2)", strokeWidth: 1, strokeDasharray: "4 2" }}
        />
        {/* Glow layer — blurred wide stroke */}
        <Area
          type="monotone"
          dataKey="count"
          stroke="#22d3ee"
          strokeWidth={6}
          strokeOpacity={0.18}
          fill="none"
          dot={false}
          activeDot={false}
          filter="url(#lineGlow)"
        />
        {/* Main line + fill */}
        <Area
          type="monotone"
          dataKey="count"
          stroke="#22d3ee"
          strokeWidth={2}
          fill="url(#trendAreaFill)"
          dot={false}
          activeDot={{ r: 5, fill: "#22d3ee", stroke: "#0f1923", strokeWidth: 2 }}
        />
      </AreaChart>
    </ResponsiveContainer>
  );
}

// ── Main Page ─────────────────────────────────────────────────────────────────
export default function AdminDashboardPage() {
  const navigate = useNavigate();
  const toast    = useToast();

  const [data, setData]           = useState({});
  const [errors, setErrors]       = useState({});
  const [lastAt, setLastAt]       = useState(null);
  const [tick, setTick]           = useState(0);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  // Fetch one slice independently: each panel paints as soon as ITS data lands,
  // so a slow endpoint (e.g. deep health) never blocks the rest of the page.
  // On success the slice value is swapped in place (no flicker) and any stale
  // error for that slice is cleared; on failure the error is recorded but the
  // previous value is kept on screen.
  const fetchSlice = useCallback((promise, key) =>
    promise
      .then((r) => {
        setData((prev) => ({ ...prev, [key]: r.data }));
        setErrors((prev) => {
          if (!prev[key]) return prev;
          const next = { ...prev }; delete next[key]; return next;
        });
      })
      .catch((e) => {
        const msg = e.response?.data?.detail || e.message || "Unavailable";
        setErrors((prev) => ({ ...prev, [key]: msg }));
      }), []);

  // Volatile tier — cheap, changes often, polled every LIVE_MS.
  const loadLive = useCallback(() => Promise.allSettled([
    fetchSlice(dashboards.soc(),                "soc"),
    fetchSlice(alerts.list({ status: "open" }), "openAlerts"),
    fetchSlice(hunting.list({ status: "running" }), "runningHunts"),
    fetchSlice(iocs.list({ limit: 6 }),         "iocs"),
    fetchSlice(correlations.list({ limit: 6 }), "corr"),
    fetchSlice(dashboards.iocStats(),           "iocStats"),
  ]).then(() => setLastAt(Date.now())), [fetchSlice]);

  // Slow tier — expensive or slow-moving, polled every SLOW_MS.
  const loadSlow = useCallback(() => Promise.allSettled([
    fetchSlice(clients.list(),  "clients"),
    fetchSlice(reports.list(),  "reports"),
    fetchSlice(health.deep(),   "health"),
  ]), [fetchSlice]);

  // Manual refresh (button) — both tiers, with a transient "Refreshing…" label.
  const refreshAll = useCallback(async () => {
    setRefreshing(true);
    try { await Promise.allSettled([loadLive(), loadSlow()]); }
    finally { setRefreshing(false); }
  }, [loadLive, loadSlow]);

  // Initial load — both tiers; each panel paints as soon as its slice arrives.
  useEffect(() => {
    loadLive();
    loadSlow();
  }, [loadLive, loadSlow]);

  // Auto-refresh — two cadences, both paused while the tab is hidden; an instant
  // refresh fires the moment the tab regains focus so it feels live on return.
  useEffect(() => {
    if (!autoRefresh) return undefined;
    const liveTimer = setInterval(() => { if (!document.hidden) loadLive(); }, LIVE_MS);
    const slowTimer = setInterval(() => { if (!document.hidden) loadSlow(); }, SLOW_MS);
    const vis = () => { if (!document.hidden) { loadLive(); loadSlow(); } };
    document.addEventListener("visibilitychange", vis);
    return () => {
      clearInterval(liveTimer);
      clearInterval(slowTimer);
      document.removeEventListener("visibilitychange", vis);
    };
  }, [autoRefresh, loadLive, loadSlow]);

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

  // Pipeline reflects ONE hunt: the running one if any, else the most recent.
  const huntIsRunning   = !!(runningHunts && runningHunts.length > 0);
  const activeHunt       = huntIsRunning ? runningHunts[0] : (recentJobs[0] || null);

  const totalIocs       = soc?.total_iocs ?? null;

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
                {autoRefresh ? "Live · 5s" : "Auto off"}
              </button>
              <button
                type="button"
                className="portal-button portal-button--secondary portal-button--sm"
                onClick={refreshAll}
                disabled={refreshing}
                aria-label="Refresh dashboard"
              >
                {refreshing ? "Refreshing…" : "Refresh"}
              </button>
            </div>
          }
        />

        {/* 2. KPI Strip */}
        <div className="kpi-strip">
          <button type="button" className="stat-card-btn" onClick={() => navigate("/admin/clients")} aria-label="Go to clients">
            <StatCard
              label="Active Tenants"
              value={cl === undefined ? "…" : (totalClients ?? "—")}
              tone="teal"
              detail={cl === undefined ? "" : errors.clients ? "Unavailable" : `${activeClients} active / ${inactiveClients} inactive`}
            />
          </button>

          <button type="button" className="stat-card-btn" onClick={() => navigate("/admin/alerts")} aria-label="Go to alerts">
            <StatCard
              label="Open Alerts"
              value={soc === undefined ? "…" : (openAlertsCount ?? "—")}
              tone={alertTone}
              detail={soc === undefined ? "" : errors.soc ? "Unavailable" : critCount > 0 ? `${critCount} critical` : "No critical alerts"}
            />
          </button>

          <button type="button" className="stat-card-btn" onClick={() => navigate("/admin/hunts")} aria-label="Go to hunts">
            <StatCard
              label="Hunts Running"
              value={runningHunts === undefined ? "…" : (runningCount ?? "—")}
              tone={huntTone}
              detail={runningHunts === undefined ? "" : errors.runningHunts ? "Unavailable" : `${last24hJobs} jobs in last 24h`}
            />
          </button>

          <button type="button" className="stat-card-btn" onClick={() => navigate("/admin/iocs")} aria-label="Go to IoCs">
            <StatCard
              label="IoCs Tracked"
              value={soc === undefined ? "…" : compact(totalIocs)}
              tone="purple"
              detail={soc === undefined ? "" : errors.soc ? "Unavailable" : totalIocs != null ? `${compact(totalIocs)} total` : "—"}
            />
          </button>

          <button type="button" className="stat-card-btn" onClick={() => navigate("/admin/platform")} aria-label="Go to platform health">
            <StatCard
              label="Platform Health"
              value={hl === undefined ? "…" : (
                <StatusPill tone={healthTone === "teal" ? "success" : healthTone === "amber" ? "warning" : healthTone === "red" ? "critical" : "neutral"}>
                  {hlStatus === "ok" ? "Operational" : hlStatus === "degraded" ? "Degraded" : hlStatus === "critical" ? "Critical" : "Unknown"}
                </StatusPill>
              )}
              tone={healthTone}
              detail={hl === undefined ? "" : errors.health ? "Unavailable" : hlChecks ? `${okServices} / ${totalServices} services up` : "—"}
            />
          </button>
        </div>

        {/* 3. Hunting Pipeline — visual centerpiece */}
        <Panel
          title={huntIsRunning ? "Hunting Pipeline · Active hunt" : "Hunting Pipeline · Last hunt"}
          subtitle={huntIsRunning
            ? "Threat intelligence flow for the currently running hunt."
            : "Threat intelligence flow for the most recent hunt."}
        >
          {soc === undefined ? (
            <LoadingState label="Loading…" />
          ) : activeHunt ? (
            <HuntingPipeline hunt={activeHunt} />
          ) : (
            <EmptyState
              label="No hunts yet"
              detail="Launch one from the Launch Center and the pipeline will appear here."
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
              {iocStats === undefined
                ? <LoadingState />
                : errors.iocStats
                  ? <ErrorState label="Could not load IoC stats." detail={errors.iocStats} onRetry={refreshAll} />
                  : <IocTypeDonut byType={iocStats?.by_type} />}
            </Panel>

            <Panel title="Severity Breakdown" subtitle="IoC risk levels in DB">
              {iocStats === undefined
                ? <LoadingState />
                : errors.iocStats
                  ? <ErrorState label="Could not load severity data." detail={errors.iocStats} onRetry={refreshAll} />
                  : <IocSeverityBars bySeverity={iocStats?.by_severity} />}
            </Panel>

            <Panel title="CTI Source Feeds" subtitle="IoCs ingested per feed">
              {iocStats === undefined
                ? <LoadingState />
                : errors.iocStats
                  ? <ErrorState label="Could not load source data." detail={errors.iocStats} onRetry={refreshAll} />
                  : <SourceFeedBars bySource={iocStats?.by_source} />}
            </Panel>

          </div>

          <div style={{ marginTop: "1rem" }}>
            <Panel title="IoC Collection Trend" subtitle="New indicators ingested per day — last 7 days">
              {iocStats === undefined
                ? <LoadingState />
                : errors.iocStats
                  ? <ErrorState label="Could not load trend." detail={errors.iocStats} onRetry={refreshAll} />
                  : <IocTrendChart dailyTrend={iocStats?.daily_trend} />}
            </Panel>
          </div>
        </div>

        {/* 6. Severity chart + Active hunts */}
        <div className="dashboard-grid">
          <Panel title="Alerts by Severity" subtitle="Open alerts across all tenants">
            {soc === undefined ? <LoadingState /> :
             errors.soc ? <ErrorState label="Could not load severity data." detail={errors.soc} onRetry={refreshAll} /> :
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
            {soc === undefined ? <LoadingState /> :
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
            {ic === undefined ? <LoadingState /> :
             errors.iocs ? <ErrorState label="Could not load IoCs." detail={errors.iocs} onRetry={refreshAll} /> :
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
            {corr === undefined ? <LoadingState /> :
             errors.corr ? <ErrorState label="Could not load correlations." detail={errors.corr} onRetry={refreshAll} /> :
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
          {rp === undefined ? <LoadingState /> :
           errors.reports ? <ErrorState label="Could not load reports." detail={errors.reports} onRetry={refreshAll} /> :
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
