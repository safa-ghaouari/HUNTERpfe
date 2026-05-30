import React, { useCallback, useEffect, useRef, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DataTable, DetailRow, EmptyState, ErrorState, FormField, FormSelect,
  LoadingState, Modal, Panel, StatusPill, useToast,
} from "../../../components/PortalShell";
import { clients } from "../../../api/clientsApi";
import { assets as assetsApi } from "../../../api/assetsApi";
import { integrations } from "../../../api/integrationsApi";

function tc(v) {
  return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}
function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

const TABS = ["overview", "integrations", "alerts", "reports", "assets"];

function downloadText(filename, text, type = "text/plain;charset=utf-8") {
  const blob = new Blob([text || ""], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

// ── Overview tab ──────────────────────────────────────────────────────────────

function OverviewTab({ client }) {
  return (
    <Panel title="Client details">
      <div className="detail-section">
        <DetailRow label="Name" value={client.name} />
        <DetailRow
          label="Status"
          value={
            <StatusPill tone={client.is_active ? "success" : "neutral"}>
              {client.is_active ? "Active" : "Inactive"}
            </StatusPill>
          }
        />
        {client.description && (
          <DetailRow label="Description" value={client.description} />
        )}
        <DetailRow label="Created" value={fdt(client.created_at)} />
        <DetailRow
          label="Client ID"
          value={<code style={{ fontSize: ".82rem", color: "var(--text-2)" }}>{client.id}</code>}
        />
        <DetailRow
          label="API key"
          value={
            client.api_key_vault_path
              ? <StatusPill tone="success">Stored in Vault</StatusPill>
              : <StatusPill tone="neutral">Not set</StatusPill>
          }
        />
      </div>
    </Panel>
  );
}

// ── Client header with at-a-glance counts ─────────────────────────────────────

function AgentConfigModal({ clientId, clientName, onClose }) {
  const toast = useToast();
  const [config, setConfig] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [section, setSection] = useState("filebeat_yaml");

  const load = useCallback(() => {
    setLoading(true);
    setError("");
    clients.getAgentConfig(clientId)
      .then((r) => setConfig(r.data))
      .catch((err) => setError(err.response?.data?.detail || "Failed to load agent configuration."))
      .finally(() => setLoading(false));
  }, [clientId]);

  useEffect(() => { load(); }, [load]);

  const sections = [
    { value: "filebeat_yaml", label: "Filebeat YAML", filename: "filebeat.yml" },
    { value: "winlogbeat_yaml", label: "Winlogbeat YAML", filename: "winlogbeat.yml" },
    { value: "http_push_curl", label: "HTTP push curl", filename: "http-push.sh" },
    { value: "syslog_instructions", label: "Syslog instructions", filename: "syslog-instructions.txt" },
  ];
  const selected = sections.find((item) => item.value === section) || sections[0];
  const content = config?.[selected.value] || "";

  async function copyCurrent() {
    try {
      await navigator.clipboard.writeText(content);
      toast("Configuration copied.", "success");
    } catch {
      toast("Clipboard is unavailable in this browser.", "error");
    }
  }

  function downloadCurrent() {
    const safeName = String(clientName || "client").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "client";
    downloadText(`${safeName}-${selected.filename}`, content);
  }

  return (
    <Modal title="Agent Configuration" subtitle={clientName} onClose={onClose} size="lg">
      {loading ? <LoadingState /> :
       error ? <ErrorState label="Could not load agent config." detail={error} onRetry={load} /> :
       config ? (
        <>
          <div className="detail-section" style={{ marginBottom: "1rem" }}>
            <DetailRow label="Logstash host" value={config.logstash_host} />
            <DetailRow label="Beats port" value={config.logstash_beats_port} />
            <DetailRow label="Syslog port" value={config.logstash_syslog_port} />
            <DetailRow label="HTTP port" value={config.logstash_http_port} />
          </div>
          <div style={{ display: "flex", gap: ".5rem", flexWrap: "wrap", alignItems: "flex-end", marginBottom: ".75rem" }}>
            <FormField label="Package item">
              <FormSelect value={section} onChange={setSection} options={sections} />
            </FormField>
            <button className="portal-button portal-button--secondary portal-button--sm" onClick={copyCurrent}>Copy</button>
            <button className="portal-button portal-button--primary portal-button--sm" onClick={downloadCurrent}>Download</button>
          </div>
          <pre style={{
            margin: 0, padding: "1rem", borderRadius: 8,
            background: "var(--surface-2)", color: "var(--text-1)",
            border: "1px solid var(--border)", overflow: "auto",
            maxHeight: "46vh", fontSize: ".78rem", lineHeight: 1.5,
          }}>{content}</pre>
        </>
       ) : null}
    </Modal>
  );
}

function ClientHeader({ client, clientId, onBack, onEdit, onSelectTab, refreshKey }) {
  const [counts, setCounts] = useState({ integrations: null, assets: null, alerts: null });
  const [showAgentConfig, setShowAgentConfig] = useState(false);

  useEffect(() => {
    let cancelled = false;

    async function load() {
      const [intR, assetsR, alertsR] = await Promise.all([
        integrations.adminList(clientId).catch(() => ({ data: [] })),
        assetsApi.list({ client_id: clientId, limit: 200 }).catch(() => ({ data: [] })),
        import("../../../api/alertsApi")
          .then((m) => m.alerts.list({ client_id: clientId, status: "open", limit: 200 }))
          .catch(() => ({ data: [] })),
      ]);
      if (cancelled) return;

      const configuredInt = (intR.data || []).filter((e) => e.configured).length;
      setCounts({
        integrations: configuredInt,
        assets:       (assetsR.data || []).length,
        alerts:       (alertsR.data || []).length,
      });
    }

    load();
    return () => { cancelled = true; };
  }, [clientId, refreshKey]);

  const items = [
    { key: "integrations", label: "Integrations", value: counts.integrations },
    { key: "assets",       label: "Assets",       value: counts.assets },
    { key: "alerts",       label: "Open alerts",  value: counts.alerts },
  ];

  return (
    <>
    {showAgentConfig ? (
      <AgentConfigModal
        clientId={clientId}
        clientName={client.name}
        onClose={() => setShowAgentConfig(false)}
      />
    ) : null}
    <div style={{
      display: "flex", flexDirection: "column", gap: "1rem",
      padding: "1.25rem 1.5rem", borderRadius: 10,
      background: "var(--bg-card)", border: "1px solid var(--border)",
    }}>
      <div style={{
        display: "flex", justifyContent: "space-between", alignItems: "flex-start",
        gap: "1rem", flexWrap: "wrap",
      }}>
        <div style={{ minWidth: 0 }}>
          <div style={{
            fontSize: ".7rem", fontWeight: 700, textTransform: "uppercase",
            letterSpacing: ".08em", color: "var(--text-2)", marginBottom: ".25rem",
          }}>
            Client
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: ".75rem", flexWrap: "wrap" }}>
            <h1 style={{
              margin: 0, fontSize: "1.5rem", fontWeight: 700,
              color: "var(--text-1)", lineHeight: 1.2,
            }}>
              {client.name}
            </h1>
            <StatusPill tone={client.is_active ? "success" : "neutral"}>
              {client.is_active ? "Active" : "Inactive"}
            </StatusPill>
          </div>
        </div>
        <div style={{ display: "flex", gap: ".5rem", flexShrink: 0 }}>
          <button className="portal-button portal-button--secondary" onClick={onBack}>All clients</button>
          <button className="portal-button portal-button--secondary" onClick={() => setShowAgentConfig(true)}>Agent config</button>
          <button className="portal-button portal-button--secondary" onClick={onEdit}>Edit</button>
        </div>
      </div>

      <div style={{
        display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))",
        gap: ".5rem", borderTop: "1px solid var(--border)", paddingTop: "1rem",
      }}>
        {items.map(({ key, label, value }) => (
          <button
            key={key}
            onClick={() => onSelectTab(key)}
            style={{
              display: "flex", flexDirection: "column", gap: ".25rem",
              padding: ".5rem .25rem", background: "transparent", border: "none",
              cursor: "pointer", textAlign: "left", borderRadius: 6,
            }}
            onMouseEnter={(e) => e.currentTarget.style.background = "var(--surface-2)"}
            onMouseLeave={(e) => e.currentTarget.style.background = "transparent"}
          >
            <div style={{
              fontSize: ".68rem", fontWeight: 600, textTransform: "uppercase",
              letterSpacing: ".06em", color: "var(--text-2)",
            }}>
              {label}
            </div>
            <div style={{
              fontSize: "1.5rem", fontWeight: 700, color: "var(--text-1)", lineHeight: 1,
            }}>
              {value === null ? "—" : value}
            </div>
          </button>
        ))}
      </div>
    </div>
    </>
  );
}

// ── Integrations tab (read-only) ──────────────────────────────────────────────
//
// Analysts cannot configure connectors — that is owned by the client at
// /client/integrations. This tab simply shows what the client has wired up so
// the SOC analyst can confirm coverage before launching a hunt.

function IntegrationsTab({ clientId }) {
  const [data, setData]       = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");

  const load = useCallback(() => {
    setLoading(true);
    integrations.adminList(clientId)
      .then((r) => { setData(r.data || []); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load integrations."))
      .finally(() => setLoading(false));
  }, [clientId]);

  useEffect(() => { load(); }, [load]);

  const configured = data.filter((e) => e.configured);

  return (
    <>
      <Panel
        title={`${configured.length} configured integration${configured.length !== 1 ? "s" : ""}`}
        actions={
          <button className="portal-button portal-button--secondary portal-button--sm" onClick={load} disabled={loading}>
            Refresh
          </button>
        }
      >
        {loading ? <LoadingState /> :
         error   ? <ErrorState label="Could not load integrations." detail={error} onRetry={load} /> :
         configured.length === 0 ? (
           <EmptyState
             label="No integrations configured yet."
             detail="Ask the client to configure at least one integration in their portal before launching a hunt against this client."
           />
         ) : (
          <DataTable
            rowKey="platform"
            rows={configured}
            columns={[
              { key: "display_name", label: "Platform" },
              { key: "category",     label: "Category",   render: (v) => tc(v) },
              { key: "integration",  label: "Status",     render: (v) => {
                const s = v?.status || "unknown";
                const tone = s === "connected" || s === "active"   ? "success"
                           : s === "failed"    || s === "error"    ? "critical"
                           : s === "configured"                    ? "warning"
                           : "neutral";
                return <StatusPill tone={tone}>{tc(s)}</StatusPill>;
              }},
              { key: "integration",  label: "Last tested", render: (v) => fdt(v?.last_tested_at) },
              { key: "integration",  label: "Last error",  render: (v) =>
                v?.last_error
                  ? <span style={{ color: "var(--critical, #ef4444)", fontSize: ".82rem" }}>
                      {v.last_error.length > 60 ? v.last_error.slice(0, 60) + "…" : v.last_error}
                    </span>
                  : "—"
              },
            ]}
          />
         )}
      </Panel>
    </>
  );
}

// ── Alerts tab ────────────────────────────────────────────────────────────────

// Local-time YYYY-MM-DD key, matching what fdt() displays in the Created column,
// so the date filter lines up with the dates the analyst actually sees.
function localDateKey(value) {
  if (!value) return "";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value).slice(0, 10);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

function AlertsTab({ clientId }) {
  const [list, setList]   = useState(null);
  const [error, setError] = useState("");
  const [dateFilter, setDateFilter] = useState("");
  const defaultedRef = useRef(false);
  const navigate = useNavigate();

  const load = useCallback(() => {
    setList(null);
    import("../../../api/alertsApi")
      .then((m) => m.alerts.list({ client_id: clientId, limit: 200 }))
      .then((r) => {
        const rows = r.data || [];
        setList(rows);
        setError("");
        // On first load, default to the most recent alert's day so the analyst
        // sees a focused view instead of the whole backlog at once.
        if (!defaultedRef.current && rows.length) {
          const latest = rows.reduce((a, b) => ((a.created_at || "") > (b.created_at || "") ? a : b));
          setDateFilter(localDateKey(latest.created_at));
          defaultedRef.current = true;
        }
      })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load alerts."));
  }, [clientId]);

  useEffect(() => { load(); }, [load]);

  if (error) return <Panel title="Alerts"><ErrorState label="Could not load alerts." detail={error} onRetry={load} /></Panel>;
  if (list === null) return <Panel title="Alerts"><LoadingState /></Panel>;

  const filtered = dateFilter
    ? list.filter((a) => localDateKey(a.created_at) === dateFilter)
    : list;

  const dateInputStyle = {
    background: "var(--surface-2)", color: "var(--text-1)",
    border: "1px solid var(--border)", borderRadius: 6,
    padding: ".35rem .55rem", fontSize: ".82rem",
  };

  return (
    <Panel
      title={`Alerts (${filtered.length}${dateFilter ? ` on ${dateFilter}` : ""})`}
      actions={
        <div style={{ display: "flex", alignItems: "center", gap: ".5rem" }}>
          <input
            type="date"
            value={dateFilter}
            onChange={(e) => setDateFilter(e.target.value)}
            aria-label="Filter alerts by date"
            style={dateInputStyle}
          />
          <button
            className={`portal-button portal-button--sm ${dateFilter ? "portal-button--secondary" : "portal-button--primary"}`}
            onClick={() => setDateFilter("")}
          >
            All dates
          </button>
          <button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>Refresh</button>
        </div>
      }
    >
      {list.length === 0 ? (
        <EmptyState label="No alerts for this client." />
      ) : filtered.length === 0 ? (
        <EmptyState label={`No alerts on ${dateFilter}.`} detail="Pick another date or choose “All dates”." />
      ) : (
        <DataTable
          columns={[
            { key: "title",     label: "Title",    render: (_v, a) => <span style={{ color: "var(--text-1)", fontWeight: 600 }}>{a.title || "—"}</span> },
            { key: "severity",  label: "Severity", render: (_v, a) => <StatusPill tone={a.severity === "critical" ? "danger" : a.severity === "high" ? "warning" : "neutral"}>{a.severity}</StatusPill> },
            { key: "status",    label: "Status",   render: (_v, a) => <StatusPill tone={a.status === "open" ? "warning" : a.status === "closed" ? "neutral" : "info"}>{a.status}</StatusPill> },
            { key: "created_at", label: "Created", render: (_v, a) => <span style={{ fontSize: ".82rem", color: "var(--text-2)" }}>{fdt(a.created_at)}</span> },
          ]}
          rows={filtered}
          rowKey={(a) => a.id}
          onRowClick={(a) => navigate(`/admin/alerts/${a.id}`)}
        />
      )}
    </Panel>
  );
}

// ── Reports tab ───────────────────────────────────────────────────────────────

function ReportsTab({ clientId }) {
  const [list, setList]   = useState(null);
  const [error, setError] = useState("");
  const navigate = useNavigate();

  const load = useCallback(() => {
    setList(null);
    import("../../../api/reportsApi")
      .then((m) => m.reports.list({ client_id: clientId, limit: 200 }))
      .then((r) => { setList(r.data || []); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load reports."));
  }, [clientId]);

  useEffect(() => { load(); }, [load]);

  if (error) return <Panel title="Reports"><ErrorState label="Could not load reports." detail={error} onRetry={load} /></Panel>;
  if (list === null) return <Panel title="Reports"><LoadingState /></Panel>;
  if (list.length === 0) return <Panel title="Reports"><EmptyState label="No reports for this client." /></Panel>;

  return (
    <Panel
      title={`Reports (${list.length})`}
      actions={<button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>Refresh</button>}
    >
      <DataTable
        columns={[
          { key: "title",       label: "Title",   render: (_v, r) => <span style={{ color: "var(--text-1)", fontWeight: 600 }}>{r.title || "—"}</span> },
          { key: "report_type", label: "Type",    render: (_v, r) => <span style={{ fontSize: ".82rem", color: "var(--text-2)" }}>{tc(r.report_type)}</span> },
          { key: "status",      label: "Status",  render: (_v, r) => {
            const s = String(r.status || "").toLowerCase();
            return <StatusPill tone={s === "ready" ? "success" : s === "failed" ? "danger" : "info"}>{r.status || "—"}</StatusPill>;
          } },
          { key: "period_end",  label: "Period",  render: (_v, r) => <span style={{ fontSize: ".82rem", color: "var(--text-2)" }}>{r.period_start ? `${r.period_start} → ${r.period_end}` : "—"}</span> },
          { key: "created_at",  label: "Created", render: (_v, r) => <span style={{ fontSize: ".82rem", color: "var(--text-2)" }}>{fdt(r.created_at)}</span> },
        ]}
        rows={list}
        rowKey={(r) => r.id}
        onRowClick={(r) => navigate(`/admin/reports/${r.id}`)}
      />
    </Panel>
  );
}

// ── Assets tab ────────────────────────────────────────────────────────────────

const ASSET_TYPE_LABELS = {
  server:      "Server",
  workstation: "Workstation",
  network:     "Network device",
  cloud:       "Cloud instance",
  iot:         "IoT",
  database:    "Database",
  application: "Application",
  other:       "Other",
};

const CRITICALITY_PALETTE = {
  critical: { bg: "rgba(255,77,114,0.08)",  border: "rgba(255,77,114,0.42)",  text: "#ff4d72" },
  high:     { bg: "rgba(255,140,60,0.08)",  border: "rgba(255,140,60,0.42)",  text: "#ff8c3c" },
  medium:   { bg: "rgba(255,184,77,0.08)",  border: "rgba(255,184,77,0.42)",  text: "#ffb84d" },
  low:      { bg: "rgba(0,212,160,0.08)",   border: "rgba(0,212,160,0.42)",   text: "#00d4a0" },
};

function CritBadge({ value }) {
  const c = CRITICALITY_PALETTE[String(value).toLowerCase()] || CRITICALITY_PALETTE.medium;
  return (
    <span style={{
      fontSize: ".68rem", fontWeight: 700, textTransform: "uppercase",
      padding: ".15rem .55rem", borderRadius: 999,
      background: c.bg, color: c.text, border: `1px solid ${c.border}`,
    }}>
      {value}
    </span>
  );
}

function AssetsTab({ clientId }) {
  const [list, setList]       = useState(null);
  const [error, setError]     = useState("");
  const [filterType, setFilterType] = useState("all");
  const [filterCrit, setFilterCrit] = useState("all");
  const [search, setSearch]   = useState("");

  const load = useCallback(() => {
    setList(null);
    assetsApi.list({ client_id: clientId, limit: 200 })
      .then((r) => { setList(r.data || []); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load assets."));
  }, [clientId]);

  useEffect(() => { load(); }, [load]);

  if (error) {
    return (
      <Panel title="Assets">
        <ErrorState label="Could not load assets." detail={error} onRetry={load} />
      </Panel>
    );
  }
  if (list === null) {
    return <Panel title="Assets"><LoadingState /></Panel>;
  }

  const types = [...new Set(list.map(a => a.asset_type))].sort();
  const crits = [...new Set(list.map(a => a.criticality))].sort();
  const q = search.trim().toLowerCase();
  const filtered = list.filter(a => {
    if (filterType !== "all" && a.asset_type !== filterType) return false;
    if (filterCrit !== "all" && a.criticality !== filterCrit) return false;
    if (q && !(
      (a.hostname || "").toLowerCase().includes(q) ||
      (a.ip_address || "").toLowerCase().includes(q) ||
      (a.os || "").toLowerCase().includes(q)
    )) return false;
    return true;
  });

  // Quick summary counts
  const byCrit = { critical: 0, high: 0, medium: 0, low: 0 };
  list.forEach(a => { byCrit[a.criticality] = (byCrit[a.criticality] || 0) + 1; });
  const activeCount = list.filter(a => a.is_active).length;

  return (
    <Panel
      title="Assets"
      actions={
        <button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>
          Refresh
        </button>
      }
    >
      {/* Summary strip */}
      <div style={{
        display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(130px, 1fr))",
        gap: ".75rem", marginBottom: "1.25rem",
      }}>
        {[
          { k: "Total",    v: list.length,      color: "var(--text-1)" },
          { k: "Active",   v: activeCount,      color: "#00d4a0" },
          { k: "Critical", v: byCrit.critical,  color: "#ff4d72" },
          { k: "High",     v: byCrit.high,      color: "#ff8c3c" },
          { k: "Medium",   v: byCrit.medium,    color: "#ffb84d" },
          { k: "Low",      v: byCrit.low,       color: "#00d4a0" },
        ].map(({ k, v, color }) => (
          <div key={k} style={{
            padding: ".75rem .9rem", borderRadius: 8,
            background: "var(--surface-2)", border: "1px solid var(--border)",
          }}>
            <div style={{ fontSize: ".65rem", fontWeight: 700, textTransform: "uppercase", letterSpacing: ".05em", color: "var(--text-2)" }}>{k}</div>
            <div style={{ fontSize: "1.25rem", fontWeight: 800, color, marginTop: ".15rem" }}>{v}</div>
          </div>
        ))}
      </div>

      {/* Filters */}
      {list.length > 0 && (
        <div style={{ display: "flex", flexWrap: "wrap", gap: ".5rem", marginBottom: "1rem", alignItems: "center" }}>
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search hostname, IP, OS…"
            style={{
              flex: "1 1 200px", minWidth: 200, padding: ".5rem .75rem",
              borderRadius: 6, background: "var(--bg-input)",
              border: "1px solid var(--border-md)", color: "var(--text-1)",
              fontSize: ".85rem",
            }}
          />
          <select
            value={filterType} onChange={(e) => setFilterType(e.target.value)}
            className="form-select" style={{ minWidth: 140 }}
          >
            <option value="all">All types</option>
            {types.map(t => <option key={t} value={t}>{ASSET_TYPE_LABELS[t] || t}</option>)}
          </select>
          <select
            value={filterCrit} onChange={(e) => setFilterCrit(e.target.value)}
            className="form-select" style={{ minWidth: 140 }}
          >
            <option value="all">All criticality</option>
            {crits.map(c => <option key={c} value={c}>{tc(c)}</option>)}
          </select>
        </div>
      )}

      {/* Table */}
      {list.length === 0 ? (
        <EmptyState
          label="No assets discovered yet."
          detail="Assets will appear here once they're discovered via Logstash log normalisation, OpenVAS scans, or registered manually."
        />
      ) : filtered.length === 0 ? (
        <EmptyState label="No assets match the current filters." />
      ) : (
        <DataTable
          columns={[
            { key: "hostname", label: "Hostname", render: (_v, a) => (
              <span style={{ fontFamily: "monospace", fontSize: ".85rem", color: "var(--text-1)" }}>
                {a.hostname || <span style={{ color: "var(--text-3)" }}>—</span>}
              </span>
            )},
            { key: "ip_address", label: "IP", render: (_v, a) => (
              <span style={{ fontFamily: "monospace", fontSize: ".82rem", color: "var(--text-2)" }}>
                {a.ip_address || "—"}
              </span>
            )},
            { key: "asset_type", label: "Type", render: (_v, a) => (
              <span style={{ fontSize: ".8rem", color: "var(--text-2)" }}>
                {ASSET_TYPE_LABELS[a.asset_type] || a.asset_type}
              </span>
            )},
            { key: "os", label: "OS", render: (_v, a) => (
              <span style={{ fontSize: ".8rem", color: "var(--text-2)" }}>
                {a.os || "—"}
              </span>
            )},
            { key: "criticality", label: "Criticality", render: (_v, a) => <CritBadge value={a.criticality} /> },
            { key: "is_active", label: "Status", render: (_v, a) => (
              <span style={{
                fontSize: ".7rem", fontWeight: 700, textTransform: "uppercase",
                padding: ".1rem .55rem", borderRadius: 999,
                background: a.is_active ? "rgba(0,212,160,0.08)" : "rgba(120,120,140,0.08)",
                color: a.is_active ? "#00d4a0" : "var(--text-3)",
                border: `1px solid ${a.is_active ? "rgba(0,212,160,0.42)" : "var(--border-md)"}`,
              }}>
                {a.is_active ? "Active" : "Inactive"}
              </span>
            )},
            { key: "discovered_at", label: "Discovered", render: (_v, a) => (
              <span style={{ fontSize: ".78rem", color: "var(--text-2)" }}>
                {a.discovered_at ? new Date(a.discovered_at).toLocaleDateString() : "—"}
              </span>
            )},
          ]}
          rows={filtered}
          rowKey={(a) => a.id}
        />
      )}
    </Panel>
  );
}

// ── Main page ─────────────────────────────────────────────────────────────────

export default function ClientDetailPage() {
  const { clientId } = useParams();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const [client, setClient]   = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");

  const tabParam = searchParams.get("tab");
  const [activeTab, setActiveTab] = useState(
    TABS.includes(tabParam) ? tabParam : "overview"
  );

  function selectTab(tab) {
    setActiveTab(tab);
    setSearchParams(tab !== "overview" ? { tab } : {}, { replace: true });
  }

  useEffect(() => {
    setLoading(true);
    clients.get(clientId)
      .then((r) => { setClient(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Client not found."))
      .finally(() => setLoading(false));
  }, [clientId]);

  if (loading) {
    return (
      <AdminLayout>
        <div className="portal-page-grid"><LoadingState /></div>
      </AdminLayout>
    );
  }

  if (error || !client) {
    return (
      <AdminLayout>
        <div className="portal-page-grid">
          <ErrorState
            label="Could not load client."
            detail={error}
            onRetry={() => navigate(0)}
          />
        </div>
      </AdminLayout>
    );
  }

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <ClientHeader
          client={client}
          clientId={clientId}
          onBack={() => navigate("/admin/clients")}
          onEdit={() => navigate(`/admin/clients/${clientId}/edit`)}
          onSelectTab={selectTab}
          refreshKey={activeTab}
        />

        {/* Tab bar */}
        <div style={{ display: "flex", gap: ".4rem", flexWrap: "wrap" }}>
          {TABS.map((tab) => (
            <button
              key={tab}
              className={`portal-button ${activeTab === tab ? "portal-button--primary" : "portal-button--secondary"}`}
              onClick={() => selectTab(tab)}
            >
              {tc(tab)}
            </button>
          ))}
        </div>

        {/* Tab content */}
        {activeTab === "overview"     && <OverviewTab client={client} />}
        {activeTab === "integrations" && <IntegrationsTab clientId={clientId} />}
        {activeTab === "alerts"       && <AlertsTab clientId={clientId} />}
        {activeTab === "reports"      && <ReportsTab clientId={clientId} />}
        {activeTab === "assets"       && <AssetsTab clientId={clientId} />}
      </div>
    </AdminLayout>
  );
}
