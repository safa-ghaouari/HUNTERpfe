import React, { useCallback, useEffect, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DataTable, DetailRow, EmptyState, ErrorState, FormField, FormInput,
  FormSelect, LoadingState, Modal, Panel, StatusPill, useToast,
} from "../../../components/PortalShell";
import { clients } from "../../../services/clientsApi";
import { connectors } from "../../../services/connectorsApi";
import { environments } from "../../../services/environmentsApi";
import { assets as assetsApi } from "../../../services/assetsApi";

function tc(v) {
  return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}
function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

const TABS = ["overview", "environments", "connectors", "alerts", "reports", "assets"];

const ENV_TYPE_OPTS = [
  { value: "cloud",      label: "Cloud" },
  { value: "on_premise", label: "On-Premise" },
  { value: "hybrid",     label: "Hybrid" },
];

const ACCESS_METHOD_CLOUD = [
  { value: "public_api", label: "Public API (Internet)" },
];

const ACCESS_METHOD_ONPREM = [
  { value: "wireguard", label: "WireGuard VPN" },
  { value: "manual",    label: "Manual / Already Connected" },
];

const ACCESS_METHOD_ALL = [
  { value: "public_api", label: "Public API (Internet)" },
  { value: "wireguard",  label: "WireGuard VPN" },
  { value: "manual",     label: "Manual / Already Connected" },
];

function accessMethodOpts(envType) {
  if (envType === "cloud")      return ACCESS_METHOD_CLOUD;
  if (envType === "hybrid")     return ACCESS_METHOD_ALL;
  return ACCESS_METHOD_ONPREM;
}

// ── Add Environment Modal ─────────────────────────────────────────────────────

function AddEnvironmentModal({ clientId, onClose, onCreated }) {
  const toast = useToast();
  const [name, setName]           = useState("");
  const [envType, setEnvType]     = useState("cloud");
  const [accessMethod, setAccessMethod] = useState("public_api");
  const [techName, setTechName]   = useState("");
  const [description, setDesc]    = useState("");
  const [wgIface, setWgIface]     = useState("");
  const [netRange, setNetRange]   = useState("");
  const [gwHost, setGwHost]       = useState("");
  const [notes, setNotes]         = useState("");
  const [saving, setSaving]       = useState(false);
  const [error, setError]         = useState("");

  function handleEnvTypeChange(v) {
    setEnvType(v);
    setAccessMethod(v === "cloud" ? "public_api" : "wireguard");
  }

  async function handleSubmit(e) {
    e.preventDefault();
    if (!name.trim()) { setError("Name is required."); return; }
    setSaving(true);
    setError("");
    try {
      const payload = {
        name:             name.trim(),
        environment_type: envType,
        access_method:    accessMethod,
        technology_name:  techName.trim() || undefined,
        description:      description.trim() || undefined,
        is_active:        true,
      };
      if (accessMethod === "wireguard") {
        if (wgIface.trim())   payload.wireguard_interface = wgIface.trim();
        if (netRange.trim())  payload.network_range       = netRange.trim();
        if (gwHost.trim())    payload.gateway_host        = gwHost.trim();
      }
      if (notes.trim()) payload.access_notes = notes.trim();

      const r = await environments.create(clientId, payload);
      toast("Environment created.", "success");
      onCreated(r.data);
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to create environment.");
    } finally {
      setSaving(false);
    }
  }

  const accessOpts = accessMethodOpts(envType);

  return (
    <Modal title="Add Environment" onClose={onClose} size="md">
      <form onSubmit={handleSubmit}>
        {error && <div className="login-error" style={{ marginBottom: "1rem" }}>{error}</div>}
        <FormField label="Name" required>
          <FormInput value={name} onChange={setName} placeholder="e.g. Production HQ" />
        </FormField>
        <FormField label="Environment type" required>
          <FormSelect value={envType} onChange={handleEnvTypeChange} options={ENV_TYPE_OPTS} />
        </FormField>
        <FormField label="Access method" required>
          <FormSelect value={accessMethod} onChange={setAccessMethod} options={accessOpts} />
        </FormField>
        {envType === "cloud" && (
          <div className="form-hint" style={{ marginBottom: "1rem", color: "var(--text-2)", fontSize: ".87rem" }}>
            Cloud environment — HUNTER will connect directly through the public API.
          </div>
        )}
        {envType === "on_premise" && (
          <div className="form-hint" style={{ marginBottom: "1rem", color: "var(--warning, #f59e0b)", fontSize: ".87rem" }}>
            On-premise environment — ensure WireGuard or network access is configured before testing connectors.
          </div>
        )}
        {accessMethod === "wireguard" && (
          <>
            <FormField label="WireGuard interface name" hint="e.g. wg-company-a">
              <FormInput value={wgIface} onChange={setWgIface} placeholder="wg-company-a" />
            </FormField>
            <FormField label="Client network range" hint="e.g. 10.10.10.0/24">
              <FormInput value={netRange} onChange={setNetRange} placeholder="10.10.10.0/24" />
            </FormField>
            <FormField label="Gateway host" hint="Optional — internal gateway IP">
              <FormInput value={gwHost} onChange={setGwHost} placeholder="10.10.10.1" />
            </FormField>
          </>
        )}
        {accessMethod === "manual" && (
          <FormField label="Access notes" hint="How is network access already configured?">
            <FormInput value={notes} onChange={setNotes} placeholder="e.g. FortiClient configured outside HUNTER." />
          </FormField>
        )}
        <FormField label="Technology / platform" hint="Optional">
          <FormInput value={techName} onChange={setTechName} placeholder="e.g. AWS us-east-1" />
        </FormField>
        <FormField label="Description">
          <FormInput value={description} onChange={setDesc} placeholder="Brief description" />
        </FormField>
        <div className="modal-footer">
          <button className="portal-button portal-button--secondary" type="button" onClick={onClose}>
            Cancel
          </button>
          <button className="portal-button portal-button--primary" type="submit" disabled={saving}>
            {saving ? "Creating…" : "Create environment"}
          </button>
        </div>
      </form>
    </Modal>
  );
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

function ClientHeader({ client, clientId, onBack, onEdit, onSelectTab, refreshKey }) {
  const [counts, setCounts] = useState({ envs: null, connectors: null, assets: null, alerts: null });

  useEffect(() => {
    let cancelled = false;

    async function load() {
      const envsR = await environments.listForClient(clientId).catch(() => ({ data: [] }));
      const envList = envsR.data || [];
      if (cancelled) return;

      const connectorCounts = await Promise.all(
        envList.map((e) =>
          environments.listConnectors(e.id)
            .then((r) => (r.data || []).length)
            .catch(() => 0)
        )
      );
      if (cancelled) return;

      const [assetsR, alertsR] = await Promise.all([
        assetsApi.list({ client_id: clientId, limit: 200 }).catch(() => ({ data: [] })),
        import("../../../services/alertsApi")
          .then((m) => m.alerts.list({ client_id: clientId, status: "OPEN", limit: 200 }))
          .catch(() => ({ data: [] })),
      ]);
      if (cancelled) return;

      setCounts({
        envs:       envList.length,
        connectors: connectorCounts.reduce((a, b) => a + b, 0),
        assets:     (assetsR.data || []).length,
        alerts:     (alertsR.data || []).length,
      });
    }

    load();
    return () => { cancelled = true; };
  }, [clientId, refreshKey]);

  const items = [
    { key: "environments", label: "Environments", value: counts.envs },
    { key: "connectors",   label: "Connectors",   value: counts.connectors },
    { key: "assets",       label: "Assets",       value: counts.assets },
    { key: "alerts",       label: "Open alerts",  value: counts.alerts },
  ];

  return (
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
  );
}

// ── Environments tab ──────────────────────────────────────────────────────────

function EnvironmentsTab({ clientId, showAddModal, setShowAddModal }) {
  const [data, setData]     = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]   = useState("");

  const load = useCallback(() => {
    setLoading(true);
    environments.listForClient(clientId)
      .then((r) => { setData(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed."))
      .finally(() => setLoading(false));
  }, [clientId]);

  useEffect(() => { load(); }, [load]);

  function handleCreated(env) {
    setData((prev) => [...prev, env]);
    setShowAddModal(false);
  }

  return (
    <>
      <Panel
        title={`${data.length} environment${data.length !== 1 ? "s" : ""}`}
        actions={
          <button
            className="portal-button portal-button--primary"
            onClick={() => setShowAddModal(true)}
          >
            + Add environment
          </button>
        }
      >
        {loading ? <LoadingState /> :
         error   ? <ErrorState label="Could not load environments." detail={error} onRetry={load} /> :
         data.length === 0 ? (
           <EmptyState
             label="No environments yet."
             detail="Add an environment to start configuring connectors."
           />
         ) : (
          <DataTable
            rowKey="id"
            rows={data}
            columns={[
              { key: "name",             label: "Name" },
              { key: "environment_type", label: "Type",          render: (v) => tc(v) },
              { key: "access_method",    label: "Access",        render: (v) => tc(v) },
              { key: "access_status",    label: "Access status", render: (v) => {
                const tone = v === "connected" ? "success" : v === "failed" ? "critical" : v === "configured" ? "warning" : "neutral";
                return <StatusPill tone={tone}>{tc(v || "unknown")}</StatusPill>;
              }},
              { key: "technology_name",  label: "Technology",    render: (v) => v || "—" },
              { key: "is_active",        label: "Status",        render: (v) => <StatusPill tone={v ? "success" : "neutral"}>{v ? "Active" : "Inactive"}</StatusPill> },
              { key: "created_at",       label: "Created",       render: fdt },
            ]}
            onRowClick={(row) => navigate(`/admin/environments/${row.id}`)}
          />
         )}
      </Panel>

      {showAddModal && (
        <AddEnvironmentModal
          clientId={clientId}
          onClose={() => setShowAddModal(false)}
          onCreated={handleCreated}
        />
      )}
    </>
  );
}

// ── Alerts tab ────────────────────────────────────────────────────────────────

function AlertsTab({ clientId }) {
  const [list, setList]   = useState(null);
  const [error, setError] = useState("");
  const navigate = useNavigate();

  const load = useCallback(() => {
    setList(null);
    import("../../../services/alertsApi")
      .then((m) => m.alerts.list({ client_id: clientId, limit: 200 }))
      .then((r) => { setList(r.data || []); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load alerts."));
  }, [clientId]);

  useEffect(() => { load(); }, [load]);

  if (error) return <Panel title="Alerts"><ErrorState label="Could not load alerts." detail={error} onRetry={load} /></Panel>;
  if (list === null) return <Panel title="Alerts"><LoadingState /></Panel>;
  if (list.length === 0) return <Panel title="Alerts"><EmptyState label="No alerts for this client." /></Panel>;

  return (
    <Panel
      title={`Alerts (${list.length})`}
      actions={<button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>Refresh</button>}
    >
      <DataTable
        columns={[
          { key: "title",     label: "Title",    render: (a) => <span style={{ color: "var(--text-1)", fontWeight: 600 }}>{a.title || "—"}</span> },
          { key: "severity",  label: "Severity", render: (a) => <StatusPill tone={a.severity === "critical" ? "danger" : a.severity === "high" ? "warning" : "neutral"}>{a.severity}</StatusPill> },
          { key: "status",    label: "Status",   render: (a) => <StatusPill tone={a.status === "open" ? "warning" : a.status === "closed" ? "neutral" : "info"}>{a.status}</StatusPill> },
          { key: "created_at", label: "Created", render: (a) => <span style={{ fontSize: ".82rem", color: "var(--text-2)" }}>{fdt(a.created_at)}</span> },
        ]}
        rows={list}
        rowKey={(a) => a.id}
        onRowClick={(a) => navigate(`/admin/alerts/${a.id}`)}
      />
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
    import("../../../services/reportsApi")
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
          { key: "title",       label: "Title",   render: (r) => <span style={{ color: "var(--text-1)", fontWeight: 600 }}>{r.title || "—"}</span> },
          { key: "report_type", label: "Type",    render: (r) => <span style={{ fontSize: ".82rem", color: "var(--text-2)" }}>{tc(r.report_type)}</span> },
          { key: "status",      label: "Status",  render: (r) => <StatusPill tone={r.status === "ready" ? "success" : r.status === "failed" ? "danger" : "info"}>{r.status}</StatusPill> },
          { key: "period_end",  label: "Period",  render: (r) => <span style={{ fontSize: ".82rem", color: "var(--text-2)" }}>{r.period_start} → {r.period_end}</span> },
          { key: "created_at",  label: "Created", render: (r) => <span style={{ fontSize: ".82rem", color: "var(--text-2)" }}>{fdt(r.created_at)}</span> },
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
            { key: "hostname", label: "Hostname", render: (a) => (
              <span style={{ fontFamily: "monospace", fontSize: ".85rem", color: "var(--text-1)" }}>
                {a.hostname || <span style={{ color: "var(--text-3)" }}>—</span>}
              </span>
            )},
            { key: "ip_address", label: "IP", render: (a) => (
              <span style={{ fontFamily: "monospace", fontSize: ".82rem", color: "var(--text-2)" }}>
                {a.ip_address || "—"}
              </span>
            )},
            { key: "asset_type", label: "Type", render: (a) => (
              <span style={{ fontSize: ".8rem", color: "var(--text-2)" }}>
                {ASSET_TYPE_LABELS[a.asset_type] || a.asset_type}
              </span>
            )},
            { key: "os", label: "OS", render: (a) => (
              <span style={{ fontSize: ".8rem", color: "var(--text-2)" }}>
                {a.os || "—"}
              </span>
            )},
            { key: "criticality", label: "Criticality", render: (a) => <CritBadge value={a.criticality} /> },
            { key: "is_active", label: "Status", render: (a) => (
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
            { key: "discovered_at", label: "Discovered", render: (a) => (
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

// ── Run history modal ─────────────────────────────────────────────────────────

function RunHistoryModal({ connector, onClose }) {
  const [runs, setRuns]       = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");

  useEffect(() => {
    connectors.listRuns(connector.id, { limit: 20 })
      .then((r) => { setRuns(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load runs."))
      .finally(() => setLoading(false));
  }, [connector.id]);

  return (
    <Modal title={`Run history — ${connector.name}`} onClose={onClose} size="lg">
      {loading ? <LoadingState /> :
       error   ? <ErrorState label="Could not load run history." detail={error} /> :
       runs.length === 0 ? (
         <EmptyState label="No runs yet." detail="This connector has not been executed yet." />
       ) : (
         <DataTable
           rowKey="id"
           rows={runs}
           columns={[
             { key: "started_at",         label: "Started",    render: fdt },
             { key: "finished_at",        label: "Finished",   render: fdt },
             { key: "status",             label: "Status",     render: (v) => {
               const tone = v === "success" ? "success" : v === "running" ? "warning" : "critical";
               return <StatusPill tone={tone}>{tc(v)}</StatusPill>;
             }},
             { key: "records_collected",  label: "Collected",  render: (v) => v ?? "—" },
             { key: "records_normalized", label: "Normalized", render: (v) => v ?? "—" },
             { key: "records_failed",     label: "Failed",     render: (v) => v ?? "—" },
             { key: "error_message",      label: "Error",      render: (v) => v
               ? <span style={{ color: "var(--critical, #ef4444)", fontSize: ".85rem" }}>{v.length > 60 ? v.slice(0, 60) + "…" : v}</span>
               : "—"
             },
           ]}
         />
       )}
      <div className="modal-footer">
        <button className="portal-button portal-button--secondary" onClick={onClose}>Close</button>
      </div>
    </Modal>
  );
}

// ── Enable schedule modal ─────────────────────────────────────────────────────

function EnableScheduleModal({ connector, onClose, onEnabled }) {
  const toast   = useToast();
  const [minutes, setMinutes] = useState(String(connector.schedule_interval_minutes || 60));
  const [saving, setSaving]   = useState(false);
  const [error, setError]     = useState("");

  async function handleSubmit(e) {
    e.preventDefault();
    const val = parseInt(minutes, 10);
    if (!val || val < 5) { setError("Minimum interval is 5 minutes."); return; }
    setSaving(true);
    setError("");
    try {
      const r = await connectors.enableSchedule(connector.id, { schedule_interval_minutes: val });
      toast("Schedule enabled.", "success");
      onEnabled(r.data);
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to enable schedule.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal title="Enable schedule" onClose={onClose} size="sm">
      <form onSubmit={handleSubmit}>
        {error && <div className="login-error" style={{ marginBottom: "1rem" }}>{error}</div>}
        <FormField label="Sync interval (minutes)" required hint="Minimum 5 minutes. E.g. 60 = every hour.">
          <FormInput type="number" value={minutes} onChange={setMinutes} placeholder="60" />
        </FormField>
        <div className="modal-footer">
          <button className="portal-button portal-button--secondary" type="button" onClick={onClose}>Cancel</button>
          <button className="portal-button portal-button--primary" type="submit" disabled={saving}>
            {saving ? "Enabling…" : "Enable schedule"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

// ── Secureworks data-type toggles modal ──────────────────────────────────────

const SW_DATA_TYPES = ["alerts", "investigations", "entities"];

function DataTypesModal({ connector, onClose }) {
  const toast = useToast();
  const [endpoints, setEndpoints] = useState([]);
  const [loading, setLoading]     = useState(true);
  const [togglingType, setTogglingType] = useState(null);
  const [error, setError]         = useState("");

  useEffect(() => {
    connectors.listEndpoints(connector.id)
      .then((r) => { setEndpoints(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load data types."))
      .finally(() => setLoading(false));
  }, [connector.id]);

  function isEnabled(dataType) {
    const ep = endpoints.find((e) => e.data_type === dataType);
    return ep ? ep.enabled : false;
  }

  async function handleToggle(dataType) {
    const current = isEnabled(dataType);
    setTogglingType(dataType);
    try {
      const r = await connectors.updateEndpointByType(connector.id, dataType, { enabled: !current });
      setEndpoints((prev) =>
        prev.map((e) => e.data_type === dataType ? r.data : e)
      );
      toast(`${tc(dataType)} ${!current ? "enabled" : "disabled"}.`, "success");
    } catch (e) {
      toast(e.response?.data?.detail || `Failed to toggle ${dataType}.`, "error");
    } finally {
      setTogglingType(null);
    }
  }

  return (
    <Modal title={`Data collection — ${connector.name}`} onClose={onClose} size="sm">
      {loading ? <LoadingState /> : error ? (
        <ErrorState label="Could not load endpoint configuration." detail={error} />
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
          <p style={{ margin: 0, color: "var(--text-2)", fontSize: ".9rem" }}>
            Select which data types HUNTER collects from this Secureworks connector.
          </p>
          {SW_DATA_TYPES.map((dt) => {
            const enabled  = isEnabled(dt);
            const toggling = togglingType === dt;
            return (
              <div
                key={dt}
                style={{
                  display: "flex", alignItems: "center", justifyContent: "space-between",
                  padding: ".65rem .9rem",
                  background: "var(--surface-2, rgba(255,255,255,.04))",
                  borderRadius: "6px",
                  border: "1px solid var(--border, rgba(255,255,255,.1))",
                }}
              >
                <div>
                  <div style={{ fontWeight: 600, fontSize: ".95rem" }}>{tc(dt)}</div>
                  <div style={{ fontSize: ".8rem", color: "var(--text-2)" }}>
                    {dt === "alerts"        && "Security alerts and detections"}
                    {dt === "investigations" && "Analyst investigations and cases"}
                    {dt === "entities"      && "Assets and entity data"}
                  </div>
                </div>
                <button
                  className={`portal-button ${enabled ? "portal-button--primary" : "portal-button--secondary"}`}
                  style={{ padding: ".25rem .7rem", fontSize: ".82rem", minWidth: "72px" }}
                  disabled={toggling}
                  onClick={() => handleToggle(dt)}
                >
                  {toggling ? "…" : enabled ? "Enabled" : "Disabled"}
                </button>
              </div>
            );
          })}
        </div>
      )}
      <div className="modal-footer">
        <button className="portal-button portal-button--secondary" onClick={onClose}>Close</button>
      </div>
    </Modal>
  );
}

// ── Connectors tab ────────────────────────────────────────────────────────────

function ConnectorsTab({ clientId }) {
  const toast = useToast();
  const [rows, setRows]               = useState([]);
  const [templateMap, setTemplateMap] = useState({});
  const [loading, setLoading]         = useState(true);
  const [error, setError]             = useState("");
  const [runningId, setRunningId]     = useState(null);
  const [togglingId, setTogglingId]   = useState(null);
  const [historyConn, setHistoryConn]   = useState(null);
  const [scheduleConn, setScheduleConn] = useState(null);
  const [dataTypesConn, setDataTypesConn] = useState(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [envsRes, tmplRes] = await Promise.all([
        environments.listForClient(clientId),
        connectors.listTemplates(),
      ]);
      const tmplMap = {};
      for (const t of tmplRes.data) tmplMap[t.id] = t.name;
      setTemplateMap(tmplMap);

      const envList = envsRes.data;
      const perEnv  = await Promise.all(
        envList.map((env) =>
          environments.listConnectors(env.id).then((r) =>
            r.data.map((c) => ({ ...c, environment_name: env.name }))
          )
        )
      );
      setRows(perEnv.flat().sort((a, b) => a.name.localeCompare(b.name)));
    } catch (e) {
      setError(e.response?.data?.detail || "Failed to load connectors.");
    } finally {
      setLoading(false);
    }
  }, [clientId]);

  useEffect(() => { load(); }, [load]);

  async function handleRun(row) {
    setRunningId(row.id);
    try {
      const r  = await connectors.run(row.id);
      const d  = r.data;
      const ok = d.status === "success";
      toast(
        ok
          ? `Sync complete — ${d.records_collected} collected, ${d.records_normalized} normalized.`
          : `Sync failed — ${d.error_message || "unknown error"}`,
        ok ? "success" : "error"
      );
      const updated = await connectors.get(row.id);
      setRows((prev) =>
        prev.map((c) => c.id === row.id ? { ...updated.data, environment_name: c.environment_name } : c)
      );
    } catch (e) {
      toast(e.response?.data?.detail || "Run failed.", "error");
    } finally {
      setRunningId(null);
    }
  }

  async function handleDisableSchedule(row) {
    setTogglingId(row.id);
    try {
      const r = await connectors.disableSchedule(row.id);
      toast("Schedule disabled.", "success");
      setRows((prev) =>
        prev.map((c) => c.id === row.id ? { ...c, ...r.data, environment_name: c.environment_name } : c)
      );
    } catch (e) {
      toast(e.response?.data?.detail || "Failed to disable schedule.", "error");
    } finally {
      setTogglingId(null);
    }
  }

  function handleScheduleEnabled(scheduleData) {
    setRows((prev) =>
      prev.map((c) =>
        c.id === scheduleConn.id ? { ...c, ...scheduleData, environment_name: c.environment_name } : c
      )
    );
    setScheduleConn(null);
  }

  const columns = [
    { key: "name",                  label: "Connector" },
    { key: "connector_template_id", label: "Type",        render: (v) => templateMap[v] || "—" },
    { key: "environment_name",      label: "Environment" },
    { key: "status",                label: "Status",      render: (v) => {
      const tone = v === "active" ? "success" : v === "error" ? "critical" : v === "running" ? "warning" : "neutral";
      return <StatusPill tone={tone}>{tc(v || "pending")}</StatusPill>;
    }},
    { key: "last_run_at",           label: "Last run",    render: fdt },
    { key: "next_run_at",           label: "Next run",    render: (v) =>
      v ? fdt(v) : <StatusPill tone="neutral">Not scheduled</StatusPill>
    },
    { key: "schedule_enabled",      label: "Schedule",    render: (v, row) =>
      <StatusPill tone={v ? "success" : "neutral"}>
        {v ? `Every ${row.schedule_interval_minutes}m` : "Off"}
      </StatusPill>
    },
    { key: "id",                    label: "Actions",     render: (_, row) => {
      const isSecureworks = (templateMap[row.connector_template_id] || "").toLowerCase().includes("secureworks");
      return (
        <div style={{ display: "flex", gap: ".35rem", flexWrap: "wrap" }}>
          <button
            className="portal-button portal-button--primary"
            style={{ padding: ".2rem .55rem", fontSize: ".82rem" }}
            disabled={runningId === row.id}
            onClick={(e) => { e.stopPropagation(); handleRun(row); }}
          >
            {runningId === row.id ? "Running…" : "Run now"}
          </button>
          <button
            className="portal-button portal-button--secondary"
            style={{ padding: ".2rem .55rem", fontSize: ".82rem" }}
            onClick={(e) => { e.stopPropagation(); setHistoryConn(row); }}
          >
            Runs
          </button>
          {isSecureworks && (
            <button
              className="portal-button portal-button--secondary"
              style={{ padding: ".2rem .55rem", fontSize: ".82rem" }}
              onClick={(e) => { e.stopPropagation(); setDataTypesConn(row); }}
            >
              Data Types
            </button>
          )}
          {row.schedule_enabled ? (
            <button
              className="portal-button portal-button--secondary"
              style={{ padding: ".2rem .55rem", fontSize: ".82rem" }}
              disabled={togglingId === row.id}
              onClick={(e) => { e.stopPropagation(); handleDisableSchedule(row); }}
            >
              {togglingId === row.id ? "…" : "Disable"}
            </button>
          ) : (
            <button
              className="portal-button portal-button--secondary"
              style={{ padding: ".2rem .55rem", fontSize: ".82rem" }}
              disabled={togglingId === row.id}
              onClick={(e) => { e.stopPropagation(); setScheduleConn(row); }}
            >
              Schedule
            </button>
          )}
        </div>
      );
    }},
  ];

  return (
    <>
      <Panel
        title={`${rows.length} connector${rows.length !== 1 ? "s" : ""}`}
        actions={
          <button className="portal-button portal-button--secondary" onClick={load} disabled={loading}>
            Refresh
          </button>
        }
      >
        {loading ? <LoadingState /> :
         error   ? <ErrorState label="Could not load connectors." detail={error} onRetry={load} /> :
         rows.length === 0 ? (
           <EmptyState
             label="No connectors configured."
             detail="Connectors are added when onboarding a client or via the environment detail page."
           />
         ) : (
           <DataTable rowKey="id" rows={rows} columns={columns} />
         )}
      </Panel>

      {historyConn && (
        <RunHistoryModal connector={historyConn} onClose={() => setHistoryConn(null)} />
      )}
      {scheduleConn && (
        <EnableScheduleModal
          connector={scheduleConn}
          onClose={() => setScheduleConn(null)}
          onEnabled={handleScheduleEnabled}
        />
      )}
      {dataTypesConn && (
        <DataTypesModal connector={dataTypesConn} onClose={() => setDataTypesConn(null)} />
      )}
    </>
  );
}

// ── Main page ─────────────────────────────────────────────────────────────────

export default function ClientDetailPage() {
  const { clientId } = useParams();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const [client, setClient]       = useState(null);
  const [loading, setLoading]     = useState(true);
  const [error, setError]         = useState("");
  const [showAddEnv, setShowAddEnv] = useState(false);

  const tabParam = searchParams.get("tab");
  const [activeTab, setActiveTab] = useState(
    TABS.includes(tabParam) ? tabParam : "overview"
  );

  function selectTab(tab) {
    setActiveTab(tab);
    setSearchParams(tab !== "overview" ? { tab } : {}, { replace: true });
  }

  // Open add-env modal if deep-linked via ?tab=environments
  useEffect(() => {
    if (tabParam === "environments") setShowAddEnv(false);
  }, [tabParam]);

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
        {activeTab === "overview" && <OverviewTab client={client} />}
        {activeTab === "environments" && (
          <EnvironmentsTab
            clientId={clientId}
            showAddModal={showAddEnv}
            setShowAddModal={setShowAddEnv}
          />
        )}
        {activeTab === "connectors" && <ConnectorsTab clientId={clientId} />}
        {activeTab === "alerts"     && <AlertsTab clientId={clientId} />}
        {activeTab === "reports"    && <ReportsTab clientId={clientId} />}
        {activeTab === "assets"     && <AssetsTab clientId={clientId} />}
      </div>
    </AdminLayout>
  );
}
