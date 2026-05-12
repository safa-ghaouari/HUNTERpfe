import React, { useCallback, useEffect, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DataTable, DetailRow, EmptyState, ErrorState, FormField, FormInput,
  FormSelect, LoadingState, Modal, Panel, PortalPageHeader, StatusPill, useToast,
} from "../../../components/PortalShell";
import { clients } from "../../../services/clientsApi";
import { environments } from "../../../services/environmentsApi";

function tc(v) {
  return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}
function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

const TABS = ["overview", "environments", "connectors", "alerts", "reports", "assets"];

const ENV_TYPE_OPTS = [
  { value: "cloud",      label: "Cloud" },
  { value: "on_premise", label: "On-Premise" },
];

const ACCESS_METHOD_CLOUD = [
  { value: "public_api", label: "Public API (Internet)" },
];

const ACCESS_METHOD_ONPREM = [
  { value: "wireguard", label: "WireGuard VPN" },
  { value: "manual",    label: "Manual / Already Connected" },
];

function accessMethodOpts(envType) {
  return envType === "cloud" ? ACCESS_METHOD_CLOUD : ACCESS_METHOD_ONPREM;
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
        {activeTab === "connectors" && <PlaceholderTab label="Connectors" />}
        {activeTab === "alerts"     && <PlaceholderTab label="Alerts" />}
        {activeTab === "reports"    && <PlaceholderTab label="Reports" />}
        {activeTab === "assets"     && <PlaceholderTab label="Assets" />}
      </div>
    </AdminLayout>
  );
}
