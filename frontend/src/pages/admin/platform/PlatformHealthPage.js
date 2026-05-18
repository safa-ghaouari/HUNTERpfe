import React, { useCallback, useEffect, useState } from "react";
import AdminLayout from "../../../components/layouts/AdminLayout";
import { DataTable, EmptyState, Panel, PortalPageHeader } from "../../../components/PortalShell";
import { health } from "../../../services/healthApi";
import { sourceHealth } from "../../../services/sourceHealthApi";
import api from "../../../services/apiClient";

// ── Status config ─────────────────────────────────────────────────────────────
const STATUS = {
  ok:            { dot: "#00d4a0", label: "Operational",   badge: "rgba(0,212,160,0.08)",   border: "rgba(0,212,160,0.42)",   text: "#00d4a0" },
  degraded:      { dot: "#ffb84d", label: "Degraded",      badge: "rgba(255,184,77,0.08)",  border: "rgba(255,184,77,0.42)",  text: "#ffb84d" },
  unavailable:   { dot: "#ff4d72", label: "Unavailable",   badge: "rgba(255,77,114,0.08)",  border: "rgba(255,77,114,0.42)",  text: "#ff4d72" },
  error:         { dot: "#ff4d72", label: "Error",         badge: "rgba(255,77,114,0.08)",  border: "rgba(255,77,114,0.42)",  text: "#ff4d72" },
  misconfigured: { dot: "#ffb84d", label: "Misconfigured", badge: "rgba(255,184,77,0.08)",  border: "rgba(255,184,77,0.42)",  text: "#ffb84d" },
  disabled:      { dot: "#5a7898", label: "Disabled",      badge: "transparent",            border: "rgba(90,120,152,0.4)",   text: "var(--text-2)" },
  unknown:       { dot: "#5a7898", label: "Unknown",       badge: "transparent",            border: "rgba(90,120,152,0.4)",   text: "var(--text-2)" },
};

// ── Category display config (order matters) ───────────────────────────────────
const CATEGORIES = [
  { key: "core",          label: "Core Platform" },
  { key: "queue",         label: "Task Queue" },
  { key: "storage",       label: "Storage" },
  { key: "secrets",       label: "Secrets & Vault" },
  { key: "search",        label: "Search & Logs" },
  { key: "logs",          label: "Logs" },
  { key: "ai",            label: "AI & NLP" },
  { key: "connectors",    label: "Connectors" },
  { key: "reports",       label: "Reports" },
  { key: "configuration", label: "Configuration" },
];

// ── Helpers ───────────────────────────────────────────────────────────────────
function groupByCategory(components) {
  const groups = {};
  Object.entries(components).forEach(([key, comp]) => {
    const cat = comp.category || "other";
    if (!groups[cat]) groups[cat] = [];
    groups[cat].push({ key, ...comp });
  });
  return groups;
}

function sectionStatus(services) {
  if (services.some((s) => s.required && ["unavailable", "error"].includes(s.status))) return "error";
  if (services.some((s) => ["degraded", "misconfigured"].includes(s.status))) return "degraded";
  if (services.some((s) => !s.required && ["unavailable", "error"].includes(s.status))) return "degraded";
  if (services.every((s) => s.status === "ok" || s.status === "disabled")) return "ok";
  if (services.some((s) => s.status === "ok")) return "degraded";
  return "unknown";
}

function overallStatus(components) {
  const all = Object.values(components);
  if (all.some((c) => c.required && ["unavailable", "error"].includes(c.status))) return "error";
  if (all.some((c) => ["degraded", "misconfigured", "unavailable"].includes(c.status))) return "degraded";
  if (all.every((c) => c.status === "ok" || c.status === "disabled")) return "ok";
  return "degraded";
}

// ── UI atoms ──────────────────────────────────────────────────────────────────
function Dot({ status, pulse }) {
  const cfg = STATUS[status] || STATUS.unknown;
  return (
    <span style={{
      display: "inline-block", width: 8, height: 8, borderRadius: "50%",
      background: cfg.dot, flexShrink: 0,
      boxShadow: pulse && status === "ok" ? `0 0 0 3px ${cfg.dot}33` : "none",
    }} />
  );
}

function Badge({ status }) {
  const cfg = STATUS[status] || STATUS.unknown;
  return (
    <span style={{
      display: "inline-flex", alignItems: "center", gap: ".3rem",
      padding: ".18rem .52rem", borderRadius: 999,
      background: cfg.badge, color: cfg.text, border: `1px solid ${cfg.border}`,
      fontSize: ".71rem", fontWeight: 700, letterSpacing: ".03em", whiteSpace: "nowrap",
    }}>
      <Dot status={status} pulse />
      {cfg.label}
    </span>
  );
}

// ── Service card ──────────────────────────────────────────────────────────────
function ServiceCard({ comp }) {
  const { name, status, message, details } = comp;
  const cfg = STATUS[status] || STATUS.unknown;
  const latency = details?.latency_ms ?? null;
  const isAlert = ["unavailable", "error", "degraded", "misconfigured"].includes(status);

  return (
    <div style={{
      background: "var(--bg-card, var(--surface-1))",
      border: `1px solid ${isAlert ? cfg.dot + "44" : "var(--border)"}`,
      borderRadius: 10, padding: "1rem 1.1rem",
      display: "flex", flexDirection: "column", gap: ".55rem",
    }}>
      {/* Header row */}
      <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", gap: ".5rem" }}>
        <div style={{ fontWeight: 700, fontSize: ".88rem", color: "var(--text-1)", lineHeight: 1.3 }}>
          {name}
        </div>
        <Badge status={status} />
      </div>

      {/* Latency */}
      {latency != null && (
        <div style={{ fontSize: ".75rem", color: "var(--text-2)" }}>
          Response: <strong style={{ color: "var(--text-1)" }}>{latency} ms</strong>
        </div>
      )}

      {/* Message */}
      {message && (
        <div style={{
          fontSize: ".76rem", lineHeight: 1.5,
          color: isAlert ? cfg.text : "var(--text-2)",
          padding: isAlert ? ".4rem .6rem" : "0",
          background: isAlert ? cfg.badge : "transparent",
          borderRadius: isAlert ? 6 : 0,
          border: isAlert ? `1px solid ${cfg.border}` : "none",
        }}>
          {message}
        </div>
      )}
    </div>
  );
}

// ── Section ───────────────────────────────────────────────────────────────────
function Section({ catDef, services }) {
  const status = sectionStatus(services);
  return (
    <Panel
      title={catDef.label}
      actions={<Badge status={status} />}
    >
      <div style={{
        display: "grid",
        gridTemplateColumns: "repeat(auto-fill, minmax(220px, 1fr))",
        gap: ".75rem",
      }}>
        {services.map((comp) => <ServiceCard key={comp.key} comp={comp} />)}
      </div>
    </Panel>
  );
}

// ── Summary banner ────────────────────────────────────────────────────────────
function SummaryBanner({ components, version, lastChecked }) {
  const all = Object.values(components);
  const total    = all.length;
  const ok       = all.filter((c) => c.status === "ok").length;
  const problems = all.filter((c) => ["unavailable", "error", "degraded", "misconfigured"].includes(c.status));
  const status   = overallStatus(components);
  const cfg      = STATUS[status] || STATUS.unknown;

  return (
    <div style={{
      display: "flex", alignItems: "center", justifyContent: "space-between",
      flexWrap: "wrap", gap: "1rem",
      padding: "1.1rem 1.4rem", borderRadius: 10,
      background: cfg.badge, border: `1px solid ${cfg.border}`,
    }}>
      <div style={{ display: "flex", alignItems: "center", gap: ".9rem" }}>
        <div style={{
          width: 42, height: 42, borderRadius: 10, background: cfg.dot,
          display: "flex", alignItems: "center", justifyContent: "center",
          fontSize: "1.2rem", color: "#fff", fontWeight: 800, flexShrink: 0,
        }}>
          {status === "ok" ? "✓" : status === "degraded" ? "⚠" : "✕"}
        </div>
        <div>
          <div style={{ fontWeight: 700, fontSize: ".98rem", color: cfg.text }}>
            {status === "ok"
              ? "All systems operational"
              : problems.length === 1
              ? `${problems[0].name} needs attention`
              : `${problems.length} services need attention`}
          </div>
          <div style={{ fontSize: ".78rem", color: cfg.text, opacity: .7, marginTop: ".15rem" }}>
            {ok} of {total} services healthy
            {version && ` · Backend v${version}`}
            {lastChecked && ` · Checked at ${lastChecked}`}
          </div>
        </div>
      </div>
      <div style={{ display: "flex", flexDirection: "column", alignItems: "flex-end", gap: ".25rem" }}>
        <Badge status={status} />
        {problems.length > 0 && (
          <div style={{ fontSize: ".72rem", color: cfg.text, opacity: .75 }}>
            {problems.map((p) => p.name).join(", ")}
          </div>
        )}
      </div>
    </div>
  );
}

// ── MITRE Sync Panel ──────────────────────────────────────────────────────────
function MitreSyncPanel() {
  const [stats,     setStats]     = useState(null);
  const [syncing,   setSyncing]   = useState(false);
  const [syncMsg,   setSyncMsg]   = useState("");
  const [syncError, setSyncError] = useState("");

  useEffect(() => {
    api.get("/admin/mitre/stats")
      .then((r) => setStats(r.data))
      .catch(() => {});
  }, []);

  async function handleSync() {
    setSyncing(true);
    setSyncMsg("");
    setSyncError("");
    try {
      const r = await api.post("/admin/mitre/sync");
      setSyncMsg(`Sync queued (task ${r.data.task_id?.slice(0, 8)}…). The catalog will update in the background.`);
    } catch (e) {
      setSyncError(e.response?.data?.detail || "Failed to queue sync.");
    } finally {
      setSyncing(false);
    }
  }

  const lastUpdated = stats?.last_updated
    ? new Date(stats.last_updated).toLocaleString()
    : "—";

  return (
    <Panel
      title="MITRE ATT&CK Catalog"
      actions={
        <span style={{
          fontSize: ".72rem", fontWeight: 600, padding: ".18rem .55rem", borderRadius: 999,
          background: "rgba(77,148,255,0.08)", border: "1px solid rgba(77,148,255,0.42)", color: "#4d94ff",
        }}>
          {stats ? `${stats.technique_count} techniques` : "Loading…"}
        </span>
      }
    >
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "1rem" }}>
        <div>
          <div style={{ fontSize: ".85rem", color: "var(--text-1)", fontWeight: 600, marginBottom: ".2rem" }}>
            Official MITRE ATT&amp;CK Enterprise technique catalog
          </div>
          <div style={{ fontSize: ".78rem", color: "var(--text-2)", lineHeight: 1.5 }}>
            Synced weekly from{" "}
            <a href="https://github.com/mitre/cti" target="_blank" rel="noreferrer"
              style={{ color: "var(--accent)" }}>
              github.com/mitre/cti
            </a>
            {" "}· Last updated: <strong style={{ color: "var(--text-1)" }}>{lastUpdated}</strong>
          </div>
        </div>
        <button
          className="portal-button portal-button--secondary"
          onClick={handleSync}
          disabled={syncing}
        >
          {syncing ? "Queuing…" : "↻ Sync now"}
        </button>
      </div>

      {syncMsg && (
        <div style={{
          marginTop: ".85rem", padding: ".6rem .9rem", borderRadius: 7,
          background: "rgba(0,212,160,0.08)", border: "1px solid rgba(0,212,160,0.42)",
          fontSize: ".78rem", color: "#00d4a0",
        }}>
          ✓ {syncMsg}
        </div>
      )}
      {syncError && (
        <div style={{
          marginTop: ".85rem", padding: ".6rem .9rem", borderRadius: 7,
          background: "rgba(255,77,114,0.08)", border: "1px solid rgba(255,77,114,0.42)",
          fontSize: ".78rem", color: "#ff4d72",
        }}>
          ✕ {syncError}
        </div>
      )}
    </Panel>
  );
}

// ── Source Health Panel ───────────────────────────────────────────────────────
function SourceHealthPanel() {
  const [rows, setRows] = useState(null);
  const [error, setError] = useState("");

  const load = useCallback(() => {
    sourceHealth.list()
      .then((r) => { setRows(r.data || []); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Source health unavailable."));
  }, []);

  useEffect(() => { load(); }, [load]);

  return (
    <Panel
      title="Source Health"
      subtitle="Legacy source and connector reliability snapshot."
      actions={<button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>Refresh</button>}
    >
      {error ? (
        <div style={{ color: "#ff4d72", fontSize: ".85rem" }}>{error}</div>
      ) : rows === null ? (
        <div style={{ color: "var(--text-2)", fontSize: ".85rem" }}>Loading source health...</div>
      ) : rows.length === 0 ? (
        <EmptyState label="No source health records." />
      ) : (
        <DataTable
          rowKey={(row) => `${row.source_type}-${row.client_id || "global"}-${row.source_name}`}
          rows={rows}
          columns={[
            { key: "source_name", label: "Source" },
            { key: "source_type", label: "Type" },
            { key: "status", label: "Status", render: (v) => <Badge status={v === "enabled" ? "ok" : v} /> },
            { key: "last_success_at", label: "Last success", render: (v) => v ? new Date(v).toLocaleString() : "-" },
            { key: "consecutive_failures", label: "Failures", render: (v) => v ?? "-" },
            { key: "last_error", label: "Last error", render: (v) => v || "-" },
          ]}
        />
      )}
    </Panel>
  );
}

// ── Page ──────────────────────────────────────────────────────────────────────
export default function PlatformHealthPage() {
  const [components,  setComponents]  = useState(null);
  const [version,     setVersion]     = useState(null);
  const [loading,     setLoading]     = useState(true);
  const [fetchError,  setFetchError]  = useState("");
  const [lastChecked, setLastChecked] = useState(null);

  const load = useCallback(() => {
    setLoading(true);
    setFetchError("");

    health.deep()
      .then((r) => {
        const data = r.data;
        const comps = data.components || data.checks || data.services || {};
        if (!Object.keys(comps).length) {
          setFetchError("Backend returned no service data.");
        } else {
          setComponents(comps);
          setVersion(data.version || null);
        }
        setLastChecked(new Date().toLocaleTimeString());
      })
      .catch((e) => {
        setFetchError(e.response?.data?.detail || e.message || "Health endpoint unreachable. The backend may be down.");
      })
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => { load(); }, [load]);

  const groups  = components ? groupByCategory(components) : {};

  // Build ordered sections: known categories first, then any extra from backend
  const knownKeys = CATEGORIES.map((c) => c.key);
  const extraKeys = Object.keys(groups).filter((k) => !knownKeys.includes(k));
  const orderedCats = [
    ...CATEGORIES.filter((c) => groups[c.key]),
    ...extraKeys.map((k) => ({ key: k, label: k.charAt(0).toUpperCase() + k.slice(1) })),
  ];

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="System"
          title="Platform Health"
          subtitle="Real-time status of all platform services and integrations"
          actions={
            <button className="portal-button portal-button--secondary" onClick={load} disabled={loading}>
              {loading ? "Checking…" : "↻ Refresh"}
            </button>
          }
        />

        {loading ? (
          <div style={{ padding: "3rem", textAlign: "center", color: "var(--text-2)", fontSize: ".9rem" }}>
            Checking all services…
          </div>
        ) : fetchError ? (
          <div style={{
            padding: "1.25rem 1.4rem", borderRadius: 10,
            background: "rgba(255,77,114,0.08)", border: "1px solid rgba(255,77,114,0.42)", color: "#ff4d72",
            display: "flex", alignItems: "center", justifyContent: "space-between", gap: "1rem",
          }}>
            <span style={{ fontWeight: 600 }}>✕ {fetchError}</span>
            <button
              className="portal-button portal-button--secondary portal-button--sm"
              onClick={load}
            >
              Retry
            </button>
          </div>
        ) : components && (
          <>
            <SummaryBanner components={components} version={version} lastChecked={lastChecked} />

            {orderedCats.map((catDef) => (
              <Section key={catDef.key} catDef={catDef} services={groups[catDef.key]} />
            ))}

            <MitreSyncPanel />
            <SourceHealthPanel />
          </>
        )}
      </div>
    </AdminLayout>
  );
}
