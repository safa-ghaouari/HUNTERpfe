import React, { useCallback, useEffect, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DataTable, DetailRow, EmptyState, ErrorState, FormField, FormInput,
  FormSelect, LoadingState, Modal, Panel, PortalPageHeader, StatusPill, useToast,
} from "../../../components/PortalShell";
import { clients } from "../../../services/clientsApi";
import { connectors } from "../../../services/connectorsApi";
import { environments } from "../../../services/environmentsApi";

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
        <DetailRow label="Name"    value={client.name} />
        <DetailRow label="Status"  value={<StatusPill tone={client.is_active ? "success" : "neutral"}>{client.is_active ? "Active" : "Inactive"}</StatusPill>} />
        {client.description && (
          <DetailRow label="Description" value={client.description} />
        )}
        <DetailRow label="Created" value={fdt(client.created_at)} />
        {client.api_key_vault_path && (
          <DetailRow label="API key" value={<StatusPill tone="success">Stored in Vault</StatusPill>} />
        )}
      </div>
    </Panel>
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

// ── Placeholder tab ───────────────────────────────────────────────────────────

function PlaceholderTab({ label }) {
  return (
    <Panel title={label}>
      <EmptyState label={`${label} view coming soon.`} detail="This section will be implemented in a future phase." />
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
        <PortalPageHeader
          eyebrow="Clients"
          title={client.name}
          subtitle={`Client ID: ${clientId}`}
          actions={
            <>
              <button
                className="portal-button portal-button--secondary"
                onClick={() => navigate("/admin/clients")}
              >
                ← All clients
              </button>
              <button
                className="portal-button portal-button--secondary"
                onClick={() => navigate(`/admin/clients/${clientId}/edit`)}
              >
                Edit
              </button>
            </>
          }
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
        {activeTab === "alerts"     && <PlaceholderTab label="Alerts" />}
        {activeTab === "reports"    && <PlaceholderTab label="Reports" />}
        {activeTab === "assets"     && <PlaceholderTab label="Assets" />}
      </div>
    </AdminLayout>
  );
}
