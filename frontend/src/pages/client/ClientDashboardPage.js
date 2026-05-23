import React, { useCallback, useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Legend,
  Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";

import ClientLayout from "../../components/layouts/ClientLayout";
import {
  EmptyState, ErrorState, LoadingState, Panel, PortalPageHeader, StatCard,
} from "../../components/PortalShell";
import { alerts } from "../../api/alertsApi";
import { reports } from "../../api/reportsApi";

// ── Colors aligned with severity / status semantics ───────────────────────────
const SEVERITY_COLORS = {
  critical: "#dc2626",
  high:     "#f97316",
  medium:   "#f59e0b",
  low:      "#3b82f6",
  info:     "#94a3b8",
};
const STATUS_COLORS = {
  open:           "#dc2626",
  investigating:  "#f59e0b",
  suspicious:     "#f97316",
  true_positive:  "#7c3aed",
  false_positive: "#94a3b8",
  escalated:      "#f43f5e",
  resolved:       "#10b981",
  closed:         "#22c55e",
};
const STATUS_ORDER = [
  "open", "investigating", "suspicious", "escalated",
  "true_positive", "false_positive", "resolved", "closed",
];

const RANGE_OPTS = [
  { value: 7,  label: "7d" },
  { value: 30, label: "30d" },
  { value: 90, label: "90d" },
];

// Silent live-refresh cadence (ms). Refreshes in place without a loading flash,
// and pauses while the tab is hidden.
const LIVE_MS = 5000;

// ── Helpers ───────────────────────────────────────────────────────────────────
function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }
function ymd(d) {
  // YYYY-MM-DD in UTC, stable for grouping
  return d.toISOString().slice(0, 10);
}
function labelFromYmd(s) {
  // "2026-05-17" → "May 17"
  const d = new Date(s + "T00:00:00Z");
  return d.toLocaleDateString(undefined, { month: "short", day: "numeric" });
}
function startOfRange(days) {
  const d = new Date();
  d.setUTCHours(0, 0, 0, 0);
  d.setUTCDate(d.getUTCDate() - (days - 1));
  return d;
}
function tcase(s) {
  return String(s || "").replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

// ── MTTR (Mean Time To Resolution) ──────────────────────────────────────────
// resolved = alerts with both created_at and triage_closed_at set.
// Returns { mttrMs, count, prettyLabel } where mttrMs is the mean in ms.
function computeMttr(alertList) {
  const resolved = alertList.filter(
    (a) => a.created_at && a.triage_closed_at,
  );
  if (resolved.length === 0) return { mttrMs: null, count: 0, prettyLabel: "—" };

  const sumMs = resolved.reduce((acc, a) => {
    const created = new Date(a.created_at).getTime();
    const closed  = new Date(a.triage_closed_at).getTime();
    return acc + Math.max(0, closed - created);
  }, 0);
  const mttrMs = sumMs / resolved.length;
  return { mttrMs, count: resolved.length, prettyLabel: prettyDuration(mttrMs) };
}

function prettyDuration(ms) {
  if (ms == null || !Number.isFinite(ms)) return "—";
  const sec = ms / 1000;
  if (sec < 60)        return `${Math.round(sec)}s`;
  const min = sec / 60;
  if (min < 60)        return `${min.toFixed(1)} min`;
  const hr  = min / 60;
  if (hr  < 24)        return `${hr.toFixed(1)} h`;
  const day = hr  / 24;
  return `${day.toFixed(1)} d`;
}

// ── Chart data builders ──────────────────────────────────────────────────────
function buildVolumeSeries(alertList, days) {
  const start = startOfRange(days);
  const buckets = new Map();
  for (let i = 0; i < days; i++) {
    const d = new Date(start);
    d.setUTCDate(start.getUTCDate() + i);
    buckets.set(ymd(d), 0);
  }
  for (const a of alertList) {
    if (!a.created_at) continue;
    const key = ymd(new Date(a.created_at));
    if (buckets.has(key)) buckets.set(key, buckets.get(key) + 1);
  }
  return [...buckets.entries()].map(([date, count]) => ({
    date, label: labelFromYmd(date), count,
  }));
}

function buildSeverityDonut(alertList) {
  const counts = {};
  for (const a of alertList) {
    const k = a.severity || "info";
    counts[k] = (counts[k] || 0) + 1;
  }
  return Object.entries(counts).map(([name, value]) => ({ name, value }));
}

function buildStatusStacked(alertList, days) {
  const start = startOfRange(days);
  const present = new Set();
  const byDay = new Map();
  for (let i = 0; i < days; i++) {
    const d = new Date(start);
    d.setUTCDate(start.getUTCDate() + i);
    byDay.set(ymd(d), { date: ymd(d), label: labelFromYmd(ymd(d)) });
  }
  for (const a of alertList) {
    if (!a.created_at) continue;
    const key = ymd(new Date(a.created_at));
    if (!byDay.has(key)) continue;
    const row = byDay.get(key);
    const st = a.status || "open";
    present.add(st);
    row[st] = (row[st] || 0) + 1;
  }
  const orderedKeys = STATUS_ORDER.filter((s) => present.has(s));
  // For days/keys without that status, recharts handles undefined as 0 — fine.
  return { rows: [...byDay.values()], statuses: orderedKeys };
}

// ── Page ─────────────────────────────────────────────────────────────────────
export default function ClientDashboardPage() {
  const navigate = useNavigate();
  const [allAlerts,  setAllAlerts]  = useState(null);
  const [reportData, setReportData] = useState(null);
  const [loading,    setLoading]    = useState(true);
  const [errors,     setErrors]     = useState({});
  const [days,       setDays]       = useState(30);

  // `silent` refreshes swap data in place without flipping the loading state,
  // so the live poll never flashes skeletons. safe() clears a slice's stale
  // error on success so a recovered endpoint stops showing "Unavailable".
  const load = useCallback((opts = {}) => {
    const silent = opts === true || opts?.silent === true;
    if (!silent) setLoading(true);
    const safe = (p, key) =>
      p.then((r) => {
        setErrors((prev) => {
          if (!prev[key]) return prev;
          const next = { ...prev }; delete next[key]; return next;
        });
        return r.data;
      }).catch((e) => {
        setErrors((prev) => ({ ...prev, [key]: e.response?.data?.detail || e.message || "Unavailable" }));
        return null;
      });
    return Promise.all([
      safe(alerts.clientList(),    "alerts"),   // full list — filter on FE for trend
      safe(reports.clientList(),   "reports"),
    ]).then(([a, r]) => {
      setAllAlerts(a || []);
      setReportData(r || []);
    }).finally(() => { if (!silent) setLoading(false); });
  }, []);

  useEffect(() => { load(); }, [load]);

  // Live silent refresh — paused while the tab is hidden; instant refetch when
  // the tab regains focus so returning to it shows current data immediately.
  useEffect(() => {
    const t = setInterval(() => { if (!document.hidden) load({ silent: true }); }, LIVE_MS);
    const vis = () => { if (!document.hidden) load({ silent: true }); };
    document.addEventListener("visibilitychange", vis);
    return () => { clearInterval(t); document.removeEventListener("visibilitychange", vis); };
  }, [load]);

  // ── Slice by selected range ────────────────────────────────────────────────
  const rangeStart = useMemo(() => startOfRange(days), [days]);
  const inRange = useMemo(() => {
    if (!allAlerts) return [];
    return allAlerts.filter((a) => a.created_at && new Date(a.created_at) >= rangeStart);
  }, [allAlerts, rangeStart]);

  // ── Metrics ────────────────────────────────────────────────────────────────
  const openAlerts     = inRange.filter((a) => a.status === "open").length;
  const criticalAlerts = inRange.filter((a) => a.severity === "critical").length;
  const latestReport   = reportData && reportData.length ? reportData[0] : null;
  const mttr           = useMemo(() => computeMttr(inRange), [inRange]);
  const recommendations = useMemo(() => {
    if (!allAlerts) return [];
    return allAlerts
      .filter((a) => a.status === "open" && a.recommended_action)
      .map((a) => ({ id: a.id, alert: a.title, action: a.recommended_action }))
      .slice(0, 5);
  }, [allAlerts]);

  // ── Chart datasets ─────────────────────────────────────────────────────────
  const volumeData   = useMemo(() => buildVolumeSeries(inRange, days), [inRange, days]);
  const severityData = useMemo(() => buildSeverityDonut(inRange), [inRange]);
  const stacked      = useMemo(() => buildStatusStacked(inRange, days), [inRange, days]);

  return (
    <ClientLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Client Portal"
          title="Security Overview"
          subtitle="Your current security posture"
          actions={
            <div style={{ display: "flex", gap: ".4rem", alignItems: "center", flexWrap: "wrap" }}>
              <div role="group" aria-label="Time range" style={{ display: "inline-flex", borderRadius: ".4rem", overflow: "hidden", border: "1px solid var(--border)" }}>
                {RANGE_OPTS.map((opt) => (
                  <button
                    key={opt.value}
                    onClick={() => setDays(opt.value)}
                    className="portal-button portal-button--sm"
                    style={{
                      borderRadius: 0, border: "none",
                      background: days === opt.value ? "var(--accent)" : "var(--surface-2)",
                      color: days === opt.value ? "white" : "var(--text-1)",
                      fontWeight: days === opt.value ? 600 : 400,
                    }}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
              <button className="portal-button portal-button--secondary portal-button--sm" onClick={load} disabled={loading}>
                {loading ? "…" : "Refresh"}
              </button>
            </div>
          }
        />

        {/* ── Stat cards ───────────────────────────────────────────────────── */}
        <div className="stats-grid">
          <StatCard
            label={`Open Alerts (${days}d)`}
            value={loading ? "…" : openAlerts}
            tone={criticalAlerts > 0 ? "red" : "teal"}
            detail={errors.alerts ? "Unavailable" : `${criticalAlerts} critical`}
          />
          <StatCard
            label={`Total Alerts (${days}d)`}
            value={loading ? "…" : inRange.length}
            tone="teal"
            detail={errors.alerts ? "Unavailable" : "Across all severities"}
          />
          <StatCard
            label="Published Reports"
            value={loading ? "…" : (reportData ? reportData.length : "—")}
            tone="teal"
            detail={errors.reports ? "Unavailable" : (latestReport ? `Latest: ${fdt(latestReport.published_at).slice(0, 10)}` : "No reports")}
          />
          <StatCard
            label="Recommendations"
            value={loading ? "…" : recommendations.length}
            tone="amber"
            detail="From open alerts"
          />
          <StatCard
            label={`MTTR (${days}d)`}
            value={loading ? "…" : mttr.prettyLabel}
            tone="teal"
            detail={
              errors.alerts ? "Unavailable"
              : mttr.count === 0
                ? "No resolved alerts yet"
                : `Across ${mttr.count} resolved alert${mttr.count === 1 ? "" : "s"}`
            }
          />
        </div>

        {/* ── Charts row 1: volume + severity ─────────────────────────────── */}
        <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 2fr) minmax(0, 1fr)", gap: "1rem" }}>
          <Panel title={`Alerts over time — last ${days} days`} subtitle="Daily alert volume across all severities">
            {loading ? <LoadingState /> :
             errors.alerts ? <ErrorState label="Could not load alerts." detail={errors.alerts} onRetry={load} /> :
             inRange.length === 0 ? <EmptyState label="No alerts in this period." /> : (
               <div style={{ width: "100%", height: 260 }}>
                 <ResponsiveContainer>
                   <AreaChart data={volumeData} margin={{ top: 10, right: 16, left: 0, bottom: 0 }}>
                     <defs>
                       <linearGradient id="alertVolumeFill" x1="0" y1="0" x2="0" y2="1">
                         <stop offset="0%"   stopColor="#3b82f6" stopOpacity={0.55} />
                         <stop offset="100%" stopColor="#3b82f6" stopOpacity={0} />
                       </linearGradient>
                     </defs>
                     <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" opacity={0.4} />
                     <XAxis dataKey="label" stroke="var(--text-2)" fontSize={11} interval="preserveStartEnd" />
                     <YAxis stroke="var(--text-2)" fontSize={11} allowDecimals={false} />
                     <Tooltip
                       contentStyle={{ background: "var(--surface)", border: "1px solid var(--border)", borderRadius: 6, fontSize: 12 }}
                       labelStyle={{ color: "var(--text-1)" }}
                     />
                     <Area type="monotone" dataKey="count" stroke="#3b82f6" strokeWidth={2} fill="url(#alertVolumeFill)" name="Alerts" />
                   </AreaChart>
                 </ResponsiveContainer>
               </div>
             )}
          </Panel>

          <Panel title="Severity breakdown" subtitle={`Distribution across last ${days} days`}>
            {loading ? <LoadingState /> :
             errors.alerts ? <ErrorState label="Unavailable" detail={errors.alerts} onRetry={load} /> :
             severityData.length === 0 ? <EmptyState label="No alerts to chart." /> : (
               <div style={{ width: "100%", height: 260 }}>
                 <ResponsiveContainer>
                   <PieChart>
                     <Pie
                       data={severityData}
                       dataKey="value"
                       nameKey="name"
                       cx="50%" cy="50%"
                       innerRadius={55} outerRadius={90}
                       paddingAngle={2}
                       label={({ name, value }) => `${tcase(name)} ${value}`}
                       labelLine={false}
                     >
                       {severityData.map((d) => (
                         <Cell key={d.name} fill={SEVERITY_COLORS[d.name] || "#94a3b8"} />
                       ))}
                     </Pie>
                     <Tooltip
                       formatter={(value, name) => [value, tcase(name)]}
                       contentStyle={{ background: "var(--surface)", border: "1px solid var(--border)", borderRadius: 6, fontSize: 12 }}
                     />
                     <Legend wrapperStyle={{ fontSize: 11 }} formatter={(v) => tcase(v)} />
                   </PieChart>
                 </ResponsiveContainer>
               </div>
             )}
          </Panel>
        </div>

        {/* ── Chart row 2: status stacked bar ──────────────────────────────── */}
        <Panel title="Alerts by status" subtitle={`Stacked daily breakdown — last ${days} days · Shows how the SOC team progresses alerts through triage`}>
          {loading ? <LoadingState /> :
           errors.alerts ? <ErrorState label="Unavailable" detail={errors.alerts} onRetry={load} /> :
           inRange.length === 0 ? <EmptyState label="No alerts in this period." /> : (
             <div style={{ width: "100%", height: 280 }}>
               <ResponsiveContainer>
                 <BarChart data={stacked.rows} margin={{ top: 10, right: 16, left: 0, bottom: 0 }}>
                   <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" opacity={0.4} />
                   <XAxis dataKey="label" stroke="var(--text-2)" fontSize={11} interval="preserveStartEnd" />
                   <YAxis stroke="var(--text-2)" fontSize={11} allowDecimals={false} />
                   <Tooltip
                     formatter={(value, name) => [value, tcase(name)]}
                     contentStyle={{ background: "var(--surface)", border: "1px solid var(--border)", borderRadius: 6, fontSize: 12 }}
                   />
                   <Legend wrapperStyle={{ fontSize: 11 }} formatter={(v) => tcase(v)} />
                   {stacked.statuses.map((st) => (
                     <Bar key={st} dataKey={st} stackId="status" fill={STATUS_COLORS[st] || "#94a3b8"} name={st} />
                   ))}
                 </BarChart>
               </ResponsiveContainer>
             </div>
           )}
        </Panel>

        {/* ── Recommendations (kept) ───────────────────────────────────────── */}
        {recommendations.length > 0 && (
          <Panel title="Recommended actions" subtitle="From your open alerts">
            <div style={{ display: "flex", flexDirection: "column", gap: ".5rem" }}>
              {recommendations.map((r, i) => (
                <div key={r.id || i} style={{ padding: ".6rem .85rem", background: "var(--surface-2)", borderRadius: ".4rem" }}>
                  <div style={{ fontSize: ".78rem", color: "var(--text-2)", marginBottom: ".15rem" }}>{r.alert}</div>
                  <div style={{ fontSize: ".9rem" }}>{r.action}</div>
                </div>
              ))}
            </div>
          </Panel>
        )}

        {/* ── Latest report (kept) ─────────────────────────────────────────── */}
        <Panel
          title="Latest Report"
          subtitle="Most recently published security report"
          actions={
            <button className="portal-button portal-button--secondary" onClick={() => navigate("/client/reports")}>
              All reports
            </button>
          }
        >
          {loading ? <LoadingState /> :
           errors.reports ? <ErrorState label="Could not load reports." detail={errors.reports} onRetry={load} /> :
           !latestReport ? <EmptyState label="No published reports." detail="Published reports will appear here." /> : (
             <div style={{ display: "flex", flexDirection: "column", gap: ".4rem" }}>
               <div style={{ fontWeight: 600, fontSize: ".95rem" }}>
                 {latestReport.title || latestReport.name || "Security Report"}
               </div>
               <div style={{ fontSize: ".82rem", color: "var(--text-2)" }}>
                 Published {fdt(latestReport.published_at)}
               </div>
               <button
                 className="portal-button portal-button--secondary portal-button--sm"
                 style={{ alignSelf: "flex-start", marginTop: ".25rem" }}
                 onClick={() => navigate(`/client/reports/${latestReport.id}`)}
               >
                 View report →
               </button>
             </div>
           )}
        </Panel>
      </div>
    </ClientLayout>
  );
}
