import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import AdminLayout from "../../components/layouts/AdminLayout";
import {
  EmptyState,
  ErrorState,
  Icon,
  LoadingState,
  StatusPill,
  useToast,
} from "../../components/PortalShell";
import HuntStatusBadge from "../../components/hunts/HuntStatusBadge";
import { alerts } from "../../api/alertsApi";
import { clients } from "../../api/clientsApi";
import { correlations } from "../../api/correlationApi";
import { dashboards } from "../../api/dashboardsApi";
import { health } from "../../api/healthApi";
import { hunting } from "../../api/huntsApi";
import { iocs } from "../../api/iocsApi";
import { reports } from "../../api/reportsApi";

const LIVE_MS = 5000;
const SLOW_MS = 30000;

const JOB_TYPE_LABELS = {
  full_hunt: "Full Hunt",
  collection: "Collection",
  nlp: "NLP",
  correlation: "Correlation",
  report_gen: "Report",
};

const SEVERITY_ORDER = ["critical", "high", "medium", "low"];
const IOC_TYPE_LABELS = {
  ip: "IP",
  domain: "Domain",
  url: "URL",
  cve: "CVE",
  md5: "MD5",
  sha1: "SHA-1",
  sha256: "SHA-256",
  hash: "Hash",
  email: "Email",
  filename: "Filename",
};
const TYPE_COLORS = ["#22d3ee", "#38bdf8", "#f59e0b", "#a78bfa", "#ef4444", "#14b8a6"];

function rel(iso) {
  if (!iso) return "-";
  const s = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

function compact(n) {
  if (n == null) return "-";
  if (n < 1000) return String(n);
  if (n < 1_000_000) return `${(n / 1000).toFixed(1).replace(/\.0$/, "")}k`;
  return `${(n / 1_000_000).toFixed(1).replace(/\.0$/, "")}M`;
}

function tc(value) {
  return String(value || "").replaceAll("_", " ").replace(/\b\w/g, (char) => char.toUpperCase());
}

function truncate(value, size = 34) {
  if (!value) return "-";
  return value.length > size ? `${value.slice(0, size - 1)}...` : value;
}

function within24h(iso) {
  return iso && (Date.now() - new Date(iso).getTime()) < 86_400_000;
}

function duration(start, end) {
  if (!start) return "-";
  const ms = (end ? new Date(end) : new Date()) - new Date(start);
  const s = Math.max(0, Math.floor(ms / 1000));
  if (s < 60) return `${s}s`;
  return `${Math.floor(s / 60)}m ${s % 60}s`;
}

function severityTone(value) {
  return { critical: "critical", high: "warning", medium: "info", low: "success", info: "neutral" }[value] || "neutral";
}

function riskClass(score) {
  if (score >= 75) return "soc-risk soc-risk--critical";
  if (score >= 50) return "soc-risk soc-risk--warning";
  if (score >= 25) return "soc-risk soc-risk--info";
  return "soc-risk";
}

function percent(value, max) {
  if (!max) return 0;
  return Math.max(4, Math.round((value / max) * 100));
}

function OverviewCard({ children, className = "", onClick, ariaLabel }) {
  const Component = onClick ? "button" : "section";
  return (
    <Component
      type={onClick ? "button" : undefined}
      className={`soc-card ${className}`}
      onClick={onClick}
      aria-label={ariaLabel}
    >
      {children}
    </Component>
  );
}

function SectionTitle({ title, subtitle, badge, action }) {
  return (
    <div className="soc-section-title">
      <div>
        <h2>{title}</h2>
        {subtitle ? <span>{subtitle}</span> : null}
      </div>
      {(badge || action) ? (
        <div className="soc-section-title__right">
          {action ? <div>{action}</div> : null}
          {badge ? <span className={`soc-tag soc-tag--${badge.tone || "neutral"}`}>{badge.label}</span> : null}
        </div>
      ) : null}
    </div>
  );
}

function KpiCard({ label, value, detail, icon, tone = "cyan", onClick }) {
  return (
    <OverviewCard className={`soc-kpi soc-kpi--${tone}`} onClick={onClick} ariaLabel={`Open ${label}`}>
      <div className="soc-kpi__top">
        <span>{label}</span>
        <Icon name={icon} size={17} />
      </div>
      <div className="soc-kpi__value">{value}</div>
      <div className="soc-kpi__sub">{detail}</div>
    </OverviewCard>
  );
}

// Animated number that eases from its previous value to the new one — gives the
// pipeline a "live" feel as counts update during a running hunt.
function CountUp({ value, duration = 750 }) {
  const [display, setDisplay] = useState(Number(value) || 0);
  const fromRef = useRef(Number(value) || 0);
  useEffect(() => {
    const from = fromRef.current;
    const to = Number(value) || 0;
    if (from === to) return undefined;
    let raf;
    const start = performance.now();
    const step = (now) => {
      const t = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - t, 3);
      setDisplay(Math.round(from + (to - from) * eased));
      if (t < 1) raf = requestAnimationFrame(step);
      else fromRef.current = to;
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [value, duration]);
  return <>{compact(display)}</>;
}

function HuntingPipelineOverview({ hunt, live }) {
  const rs = hunt?.result_summary || {};
  const running = Boolean(live);
  const reportDone = Boolean(rs.report_ready || rs.report_id);
  const correlation =
    rs.correlation_findings_total != null
      ? rs.correlation_findings_total
      : (rs.correlation_findings_created || 0) + (rs.pattern_findings_created || 0);
  const stages = [
    {
      number: "01",
      icon: "clients",
      title: "Client Integration",
      value: rs.logs_ingested || 0,
      label: "logs ingested",
      active: running || (rs.logs_ingested || 0) > 0,
    },
    {
      number: "02",
      icon: "iocs",
      title: "Correlation",
      value: correlation,
      label: "findings raised",
      active: running || correlation > 0,
    },
    {
      number: "03",
      icon: "reports",
      title: "Restitution",
      value: reportDone ? 1 : 0,
      label: reportDone ? "report generated" : "reports generated",
      active: reportDone,
    },
  ];

  return (
    <div className="soc-pipeline">
      {stages.map((stage, index) => (
        <React.Fragment key={stage.number}>
          <div className={`soc-stage${stage.active ? " is-active" : ""}${running && stage.active ? " is-live" : ""}`}>
            <div className="soc-stage__head">
              <span className="soc-stage__icon"><Icon name={stage.icon} size={20} /></span>
              <span className="soc-stage__number">{stage.number}</span>
            </div>
            <h3>{stage.title}</h3>
            <div className="soc-stage__value"><CountUp value={stage.value} /></div>
            <p>{stage.label}</p>
          </div>
          {index < stages.length - 1 && (
            <div className={`soc-arrow${running ? " is-live" : ""}`} aria-hidden="true">
              <span /><span /><span />
            </div>
          )}
        </React.Fragment>
      ))}
    </div>
  );
}

function DonutChart({ byType }) {
  const entries = Object.entries(byType || {})
    .filter(([, value]) => value > 0)
    .sort(([, a], [, b]) => b - a)
    .slice(0, 5);
  const total = entries.reduce((sum, [, value]) => sum + value, 0);

  if (!total) return <EmptyState label="No IoC data yet." />;

  let cursor = 0;
  const stops = entries.map(([, value], index) => {
    const start = cursor;
    cursor += (value / total) * 100;
    return `${TYPE_COLORS[index % TYPE_COLORS.length]} ${start}% ${cursor}%`;
  });

  return (
    <div className="soc-donut-wrap">
      <div className="soc-donut" style={{ background: `conic-gradient(${stops.join(", ")})` }} />
      <div className="soc-legend">
        {entries.map(([type, value], index) => (
          <div className="soc-legend__item" key={type}>
            <span><i style={{ background: TYPE_COLORS[index % TYPE_COLORS.length] }} />{IOC_TYPE_LABELS[type] || type.toUpperCase()}</span>
            <b>{Math.round((value / total) * 100)}%</b>
          </div>
        ))}
      </div>
    </div>
  );
}

function Bars({ data, colorMap, emptyLabel = "No data yet." }) {
  const entries = Object.entries(data || {})
    .filter(([, value]) => value > 0)
    .sort(([, a], [, b]) => b - a)
    .slice(0, 5);
  const max = entries[0]?.[1] || 0;

  if (!entries.length) return <EmptyState label={emptyLabel} />;

  return (
    <div>
      {entries.map(([label, value], index) => {
        const color = colorMap?.[label] || ["cyan", "blue", "amber", "purple", "green"][index % 5];
        return (
          <div className="soc-bar-row" key={label}>
            <div className="soc-bar-label">
              <span>{IOC_TYPE_LABELS[label] || tc(label)}</span>
              <b>{compact(value)}</b>
            </div>
            <div className="soc-bar-track">
              <div className={`soc-bar-fill soc-bar-fill--${color}`} style={{ width: `${percent(value, max)}%` }} />
            </div>
          </div>
        );
      })}
    </div>
  );
}

function TrendChart({ dailyTrend }) {
  const trend = (dailyTrend || [])
    .slice(-7)
    .map((entry) => ({
      label: entry.date || entry.day || "",
      count: Number(entry.count || entry.value || 0),
    }));

  if (!trend.length) {
    return <EmptyState label="No collection trend data yet." />;
  }

  const max = Math.max(...trend.map((entry) => entry.count), 1);
  const width = 900;
  const height = 180;
  const padX = trend.length === 1 ? width / 2 : 0;
  const step = trend.length === 1 ? 0 : width / (trend.length - 1);
  const points = trend.map((entry, index) => {
    const x = trend.length === 1 ? padX : index * step;
    const y = 150 - (entry.count / max) * 112;
    return [x, Math.max(28, Math.min(150, y))];
  });
  const linePath = points.map(([x, y], index) => `${index === 0 ? "M" : "L"}${x.toFixed(1)} ${y.toFixed(1)}`).join(" ");
  const areaPath = `${linePath} L${points[points.length - 1][0].toFixed(1)} ${height} L${points[0][0].toFixed(1)} ${height} Z`;

  return (
    <>
      <div className="soc-trend">
        <svg viewBox="0 0 900 180" preserveAspectRatio="none" aria-hidden="true">
          <defs>
            <linearGradient id="socTrendFill" x1="0" x2="0" y1="0" y2="1">
              <stop offset="0%" stopColor="#22d3ee" stopOpacity="0.32" />
              <stop offset="100%" stopColor="#22d3ee" stopOpacity="0" />
            </linearGradient>
          </defs>
          <path d={areaPath} fill="url(#socTrendFill)" />
          <path d={linePath} fill="none" stroke="#22d3ee" strokeWidth="4" strokeLinecap="round" strokeLinejoin="round" />
          {points.map(([x, y], index) => (
            <circle key={`${x}-${y}-${index}`} cx={x} cy={y} r="4" fill="#22d3ee" />
          ))}
        </svg>
      </div>
      <div className="soc-trend-labels">
        {trend.map(({ label }, index) => (
          <span key={`${label}-${index}`}>{label.length > 5 ? label.slice(5) : label}</span>
        ))}
      </div>
    </>
  );
}

function SimpleTable({ columns, rows, rowKey, onRowClick, emptyLabel }) {
  if (!rows?.length) return <EmptyState label={emptyLabel || "No records yet."} />;

  return (
    <div className="soc-table-scroll">
      <table className={`soc-table${onRowClick ? " soc-table--clickable" : ""}`}>
        <thead>
          <tr>{columns.map((column) => <th key={column.key}>{column.label}</th>)}</tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr
              key={typeof rowKey === "function" ? rowKey(row) : row[rowKey] ?? index}
              onClick={onRowClick ? () => onRowClick(row) : undefined}
            >
              {columns.map((column) => (
                <td key={column.key}>{column.render ? column.render(row[column.key], row) : row[column.key] ?? "-"}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function AdminDashboardPage() {
  const navigate = useNavigate();
  const toast = useToast();

  const [data, setData] = useState({});
  const [errors, setErrors] = useState({});
  const [lastAt, setLastAt] = useState(null);
  const [tick, setTick] = useState(0);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [selectedClientId, setSelectedClientId] = useState(null);

  const fetchSlice = useCallback((promise, key) =>
    promise
      .then((response) => {
        setData((prev) => ({ ...prev, [key]: response.data }));
        setErrors((prev) => {
          if (!prev[key]) return prev;
          const next = { ...prev };
          delete next[key];
          return next;
        });
      })
      .catch((error) => {
        const msg = error.response?.data?.detail || error.message || "Unavailable";
        setErrors((prev) => ({ ...prev, [key]: msg }));
      }), []);

  const loadLive = useCallback(() => Promise.allSettled([
    fetchSlice(dashboards.soc(), "soc"),
    fetchSlice(alerts.list({ status: "open" }), "openAlerts"),
    fetchSlice(hunting.list({ status: "running" }), "runningHunts"),
    fetchSlice(hunting.list(), "allHunts"),
    fetchSlice(iocs.list({ limit: 6 }), "iocs"),
    fetchSlice(correlations.list({ limit: 6 }), "corr"),
    fetchSlice(dashboards.iocStats(), "iocStats"),
  ]).then(() => setLastAt(Date.now())), [fetchSlice]);

  const loadSlow = useCallback(() => Promise.allSettled([
    fetchSlice(clients.list(), "clients"),
    fetchSlice(reports.list(), "reports"),
    fetchSlice(health.deep(), "health"),
  ]), [fetchSlice]);

  const refreshAll = useCallback(async () => {
    setRefreshing(true);
    try {
      await Promise.allSettled([loadLive(), loadSlow()]);
    } finally {
      setRefreshing(false);
    }
  }, [loadLive, loadSlow]);

  useEffect(() => {
    loadLive();
    loadSlow();
  }, [loadLive, loadSlow]);

  useEffect(() => {
    if (!autoRefresh) return undefined;
    const liveTimer = setInterval(() => { if (!document.hidden) loadLive(); }, LIVE_MS);
    const slowTimer = setInterval(() => { if (!document.hidden) loadSlow(); }, SLOW_MS);
    const onVisibility = () => {
      if (!document.hidden) {
        loadLive();
        loadSlow();
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      clearInterval(liveTimer);
      clearInterval(slowTimer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [autoRefresh, loadLive, loadSlow]);

  useEffect(() => {
    const timer = setInterval(() => setTick((value) => value + 1), 10000);
    return () => clearInterval(timer);
  }, []);

  const { soc, openAlerts, runningHunts, allHunts, clients: cl, reports: rp, health: hl, iocs: ic, corr, iocStats } = data;
  const totalClients = cl ? cl.length : null;
  const activeClients = cl ? cl.filter((client) => client.is_active).length : 0;
  const openAlertsCount = soc?.open_alerts ?? (openAlerts ? openAlerts.length : null);
  const criticalAlerts = openAlerts ? openAlerts.filter((alert) => alert.severity === "critical").length : 0;
  const highAlerts = openAlerts ? openAlerts.filter((alert) => alert.severity === "high").length : 0;
  const runningCount = runningHunts ? runningHunts.length : null;
  const recentJobs = soc?.recent_jobs || [];
  const last24hJobs = recentJobs.filter((job) => within24h(job.created_at)).length;
  const clientNameFor = (id) =>
    (cl || []).find((client) => client.id === id)?.name ||
    (id ? `Client ${String(id).slice(0, 8)}` : "Unknown client");
  const isLiveHunt = (hunt) => hunt?.status === "running" || hunt?.status === "pending";
  // Latest hunt per client (a live hunt wins, otherwise the most recent).
  const huntByClient = new Map();
  for (const hunt of allHunts || []) {
    if (!hunt || !hunt.client_id) continue;
    const current = huntByClient.get(hunt.client_id);
    if (
      !current ||
      (isLiveHunt(hunt) && !isLiveHunt(current)) ||
      (isLiveHunt(hunt) === isLiveHunt(current) &&
        new Date(hunt.created_at || 0) > new Date(current.created_at || 0))
    ) {
      huntByClient.set(hunt.client_id, hunt);
    }
  }
  // The picker lists EVERY client — ordered live-hunt first, then clients with
  // any hunt, then the rest alphabetically. Clients with no hunt show zeros.
  const clientOptions = [...(cl || [])].sort((a, b) => {
    const score = (client) => {
      const hunt = huntByClient.get(client.id);
      return isLiveHunt(hunt) ? 2 : hunt ? 1 : 0;
    };
    return score(b) - score(a) || (a.name || "").localeCompare(b.name || "");
  });
  const defaultClientId = clientOptions[0]?.id || null;
  const activeClientId =
    selectedClientId && clientOptions.some((client) => client.id === selectedClientId)
      ? selectedClientId
      : defaultClientId;
  const selectedHunt = activeClientId ? huntByClient.get(activeClientId) || null : null;
  const totalIocs = soc?.total_iocs ?? null;
  const hlStatus = hl?.status ?? null;
  const hlChecks = hl?.checks || null;
  const okServices = hlChecks ? Object.values(hlChecks).filter((value) => value === "ok").length : 0;
  const totalServices = hlChecks ? Object.keys(hlChecks).length : 0;
  const awaitingReview = rp ? rp.filter((report) => report.review_status === "generated" || report.status === "ready") : [];
  const clientMap = (cl || []).reduce((map, client) => ({ ...map, [client.id]: client.name }), {});
  const updatedAgo = lastAt
    ? (() => {
        const seconds = Math.floor((Date.now() - lastAt) / 1000);
        return seconds < 60 ? `${seconds}s ago` : `${Math.floor(seconds / 60)}m ago`;
      })()
    : null;
  void tick;

  const severityCounts = soc?.severity_counts || {};
  const iocSeverityColors = { critical: "red", high: "amber", medium: "cyan", low: "green", info: "blue" };
  const alertSeverityData = useMemo(() => (
    SEVERITY_ORDER.reduce((acc, severity) => ({ ...acc, [severity]: severityCounts[severity] || 0 }), {})
  ), [severityCounts]);

  function copyIoc(value) {
    if (!navigator.clipboard || !value) return;
    navigator.clipboard.writeText(value).then(() => toast && toast("Copied to clipboard", "success"));
  }

  return (
    <AdminLayout>
      <div className="soc-overview">
        <section className="soc-hero">
          <div>
            <div className="soc-eyebrow">SOC Command Center</div>
            <h1>Threat Hunting Overview</h1>
          </div>
          <div className="soc-hero__actions">
            <button
              type="button"
              className={`soc-pill${autoRefresh ? " is-live" : ""}`}
              onClick={() => setAutoRefresh((value) => !value)}
            >
              {autoRefresh ? "Live · 5s" : "Auto off"}
            </button>
            {updatedAgo ? <span className="soc-updated">Updated {updatedAgo}</span> : null}
            <button type="button" className="soc-btn" onClick={refreshAll} disabled={refreshing}>
              {refreshing ? "Refreshing..." : "Refresh"}
            </button>
          </div>
        </section>

        <section className="soc-grid soc-kpis">
          <KpiCard
            label="Active Tenants"
            icon="clients"
            tone="cyan"
            value={cl === undefined ? "..." : totalClients ?? "-"}
            detail={cl === undefined ? "" : errors.clients ? "Unavailable" : `${activeClients} active`}
            onClick={() => navigate("/admin/clients")}
          />
          <KpiCard
            label="Open Alerts"
            icon="alerts"
            tone={criticalAlerts > 0 ? "red" : "amber"}
            value={soc === undefined ? "..." : openAlertsCount ?? "-"}
            detail={soc === undefined ? "" : errors.soc ? "Unavailable" : `${criticalAlerts} critical, ${highAlerts} high`}
            onClick={() => navigate("/admin/alerts")}
          />
          <KpiCard
            label="Running Hunts"
            icon="launch"
            tone={runningCount > 0 ? "amber" : "cyan"}
            value={runningHunts === undefined ? "..." : runningCount ?? "-"}
            detail={runningHunts === undefined ? "" : errors.runningHunts ? "Unavailable" : `${last24hJobs} jobs in last 24h`}
            onClick={() => navigate("/admin/hunts")}
          />
          <KpiCard
            label="IoCs Tracked"
            icon="iocs"
            tone="purple"
            value={soc === undefined ? "..." : compact(totalIocs)}
            detail={soc === undefined ? "" : errors.soc ? "Unavailable" : totalIocs != null ? `${compact(totalIocs)} total` : "-"}
            onClick={() => navigate("/admin/iocs")}
          />
          <KpiCard
            label="Platform Health"
            icon="platform"
            tone={hlStatus === "ok" ? "green" : hlStatus === "degraded" ? "amber" : hlStatus ? "red" : "cyan"}
            value={hl === undefined ? "..." : hlStatus === "ok" ? "OK" : tc(hlStatus || "Unknown")}
            detail={hl === undefined ? "" : errors.health ? "Unavailable" : hlChecks ? `${okServices} / ${totalServices} services reachable` : "-"}
            onClick={() => navigate("/admin/platform")}
          />
        </section>

        <OverviewCard className="soc-section">
          <SectionTitle
            title="Hunting Pipeline"
            subtitle={activeClientId ? `Current active hunt flow from client ${clientNameFor(activeClientId)}.` : "Add a client to activate the pipeline."}
            badge={
              selectedHunt
                ? { label: isLiveHunt(selectedHunt) ? "Active Hunt" : "Last Hunt", tone: "ok" }
                : activeClientId
                ? { label: "No hunt yet", tone: "neutral" }
                : null
            }
            action={
              clientOptions.length ? (
                <select
                  className="soc-select"
                  value={activeClientId || ""}
                  onChange={(event) => setSelectedClientId(event.target.value)}
                  aria-label="Select which client's hunt pipeline to view"
                >
                  {clientOptions.map((client) => (
                    <option key={client.id} value={client.id}>
                      {client.name}{isLiveHunt(huntByClient.get(client.id)) ? " · live" : ""}
                    </option>
                  ))}
                </select>
              ) : null
            }
          />
          {cl === undefined ? <LoadingState label="Loading..." /> : clientOptions.length ? <HuntingPipelineOverview hunt={selectedHunt} live={isLiveHunt(selectedHunt)} /> : <EmptyState label="No clients yet." />}
        </OverviewCard>

        <section className="soc-grid soc-three soc-section">
          <OverviewCard className="soc-chart-card">
            <SectionTitle title="IoC by Type" subtitle="Current database" />
            {iocStats === undefined ? <LoadingState /> :
             errors.iocStats ? <ErrorState label="Could not load IoC stats." detail={errors.iocStats} onRetry={refreshAll} /> :
             <DonutChart byType={iocStats?.by_type} />}
          </OverviewCard>

          <OverviewCard className="soc-chart-card">
            <SectionTitle title="IoC Severity" subtitle="Risk distribution" />
            {iocStats === undefined ? <LoadingState /> :
             errors.iocStats ? <ErrorState label="Could not load severity data." detail={errors.iocStats} onRetry={refreshAll} /> :
             <Bars data={iocStats?.by_severity} colorMap={iocSeverityColors} emptyLabel="No rated IoCs yet." />}
          </OverviewCard>

          <OverviewCard className="soc-chart-card">
            <SectionTitle title="CTI Source Feeds" subtitle="Top sources" />
            {iocStats === undefined ? <LoadingState /> :
             errors.iocStats ? <ErrorState label="Could not load source data." detail={errors.iocStats} onRetry={refreshAll} /> :
             <Bars data={iocStats?.by_source} emptyLabel="No source data yet." />}
          </OverviewCard>
        </section>

        <OverviewCard className="soc-section">
          <SectionTitle title="IoC Collection Trend" subtitle="Collected indicators during the last 7 days." />
          {iocStats === undefined ? <LoadingState /> :
           errors.iocStats ? <ErrorState label="Could not load trend." detail={errors.iocStats} onRetry={refreshAll} /> :
           <TrendChart dailyTrend={iocStats?.daily_trend} />}
        </OverviewCard>

        <section className="soc-grid soc-two soc-section">
          <OverviewCard>
            <SectionTitle title="Alerts by Severity" subtitle="Open alerts" />
            {soc === undefined ? <LoadingState /> :
             errors.soc ? <ErrorState label="Could not load severity data." detail={errors.soc} onRetry={refreshAll} /> :
             <Bars data={alertSeverityData} colorMap={iocSeverityColors} emptyLabel="No open alerts." />}
          </OverviewCard>

          <OverviewCard>
            <SectionTitle
              title="Active Hunts"
              subtitle="Latest operations"
              action={<button type="button" className="soc-link-btn" onClick={() => navigate("/admin/hunts")}>View all</button>}
            />
            {soc === undefined ? <LoadingState /> : (
              <SimpleTable
                rowKey={(row) => row.id || row.created_at}
                rows={recentJobs.slice(0, 5)}
                emptyLabel="No recent hunts."
                onRowClick={(row) => navigate(`/admin/hunts/${row.id}`)}
                columns={[
                  { key: "type", label: "Type", render: (value) => JOB_TYPE_LABELS[value] || tc(value) },
                  { key: "status", label: "Status", render: (value) => <HuntStatusBadge status={value} /> },
                  { key: "created_at", label: "Started", render: rel },
                  { key: "started_at", label: "Duration", render: (value, row) => duration(value || row.created_at, row.finished_at) },
                ]}
              />
            )}
          </OverviewCard>
        </section>

        <section className="soc-grid soc-two soc-section">
          <OverviewCard>
            <SectionTitle
              title="Latest Indicators of Compromise"
              subtitle="Collected recently"
              action={<button type="button" className="soc-link-btn" onClick={() => navigate("/admin/iocs")}>View all</button>}
            />
            {ic === undefined ? <LoadingState /> :
             errors.iocs ? <ErrorState label="Could not load IoCs." detail={errors.iocs} onRetry={refreshAll} /> : (
              <SimpleTable
                rowKey="id"
                rows={(ic || []).slice(0, 5)}
                emptyLabel="No indicators yet."
                onRowClick={(row) => navigate(`/admin/iocs/${row.id}`)}
                columns={[
                  { key: "type", label: "Type", render: (value) => tc(value) },
                  { key: "value", label: "Value", render: (value) => (
                    <button type="button" className="soc-mono-btn" title={value} onClick={(event) => { event.stopPropagation(); copyIoc(value); }}>
                      {truncate(value, 28)}
                    </button>
                  ) },
                  { key: "source", label: "Source", render: (value) => truncate(value, 18) },
                  { key: "first_seen", label: "First Seen", render: rel },
                ]}
              />
            )}
          </OverviewCard>

          <OverviewCard>
            <SectionTitle
              title="Top Correlations"
              subtitle="Highest priority"
              action={<button type="button" className="soc-link-btn" onClick={() => navigate("/admin/correlations")}>View all</button>}
            />
            {corr === undefined ? <LoadingState /> :
             errors.corr ? <ErrorState label="Could not load correlations." detail={errors.corr} onRetry={refreshAll} /> : (
              <SimpleTable
                rowKey="id"
                rows={[...(corr || [])].sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0)).slice(0, 5)}
                emptyLabel="No correlation findings yet."
                onRowClick={(row) => navigate(`/admin/correlations/${row.id}`)}
                columns={[
                  { key: "ioc_value", label: "IoC", render: (value) => <span className="soc-mono">{truncate(value, 22)}</span> },
                  { key: "risk_score", label: "Risk", render: (value) => <span className={riskClass(value || 0)}>{value ?? "-"}</span> },
                  { key: "severity", label: "Severity", render: (value) => value ? <StatusPill tone={severityTone(value)}>{tc(value)}</StatusPill> : "-" },
                  { key: "asset_count", label: "Assets", render: (value) => value ?? "-" },
                  { key: "created_at", label: "Detected", render: rel },
                ]}
              />
            )}
          </OverviewCard>
        </section>

        <OverviewCard className="soc-section soc-footer-panel">
          <div>
            <SectionTitle title="Reports Awaiting Review" />
            <p>{awaitingReview.length} generated hunting report{awaitingReview.length === 1 ? "" : "s"} require SOC validation before publication to clients.</p>
          </div>
          <button type="button" className="soc-btn soc-btn--primary" onClick={() => navigate("/admin/reports")}>
            Review Reports
          </button>
        </OverviewCard>
      </div>
    </AdminLayout>
  );
}
