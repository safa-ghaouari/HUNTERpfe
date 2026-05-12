import React, { useCallback, useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DataTable, EmptyState, ErrorState, FormField, FormInput, FormSelect,
  LoadingState, Modal, Panel, PortalPageHeader, StatusPill, useToast,
} from "../../../components/PortalShell";
import { clients } from "../../../services/clientsApi";
import { environments } from "../../../services/environmentsApi";

function tc(v) {
  return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}
function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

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

function accessStatusTone(s) {
  if (s === "connected") return "success";
  if (s === "failed")    return "critical";
  if (s === "configured") return "warning";
  return "neutral";
}

function AddEnvironmentModal({ clientId, onClose, onCreated }) {
  const toast = useToast();
  const [step, setStep]       = useState(1);
  const [name, setName]       = useState("");
  const [envType, setEnvType] = useState("cloud");
  const [accessMethod, setAccessMethod] = useState("public_api");
  const [techName, setTechName] = useState("");
  const [description, setDesc]  = useState("");
  const [wgIface, setWgIface]   = useState("");
  const [netRange, setNetRange] = useState("");
  const [gwHost, setGwHost]     = useState("");
  const [notes, setNotes]       = useState("");
  const [saving, setSaving]     = useState(false);
  const [error, setError]       = useState("");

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
        if (wgIface.trim()) payload.wireguard_interface = wgIface.trim();
        if (netRange.trim()) payload.network_range       = netRange.trim();
        if (gwHost.trim())   payload.gateway_host        = gwHost.trim();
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
            <FormField label="WireGuard interface name" required hint="e.g. wg-company-a">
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
            <FormInput
              value={notes}
              onChange={setNotes}
              placeholder="e.g. FortiClient configured outside HUNTER by the admin."
            />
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

export default function ClientEnvironmentsPage() {
  const { clientId } = useParams();
  const navigate     = useNavigate();
  const toast        = useToast();

  const [client, setClient]   = useState(null);
  const [data, setData]       = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [showAdd, setShowAdd] = useState(false);

  const load = useCallback(() => {
    setLoading(true);
    Promise.all([
      clients.get(clientId),
      environments.listForClient(clientId),
    ])
      .then(([cr, er]) => {
        setClient(cr.data);
        setData(er.data);
        setError("");
      })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load environments."))
      .finally(() => setLoading(false));
  }, [clientId]);

  useEffect(() => { load(); }, [load]);

  function handleCreated(env) {
    setData((prev) => [...prev, env]);
    setShowAdd(false);
  }

  if (loading) {
    return (
      <AdminLayout>
        <div className="portal-page-grid"><LoadingState /></div>
      </AdminLayout>
    );
  }

  if (error) {
    return (
      <AdminLayout>
        <div className="portal-page-grid">
          <ErrorState label="Could not load environments." detail={error} onRetry={load} />
        </div>
      </AdminLayout>
    );
  }

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow={client ? `Clients / ${client.name}` : "Clients"}
          title="Environments"
          subtitle={`${data.length} environment${data.length !== 1 ? "s" : ""}`}
          actions={
            <>
              <button
                className="portal-button portal-button--secondary"
                onClick={() => navigate(`/admin/clients/${clientId}`)}
              >
                ← Back to client
              </button>
              <button
                className="portal-button portal-button--primary"
                onClick={() => setShowAdd(true)}
              >
                + Add environment
              </button>
            </>
          }
        />

        <Panel>
          {data.length === 0 ? (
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
                { key: "access_status",    label: "Access status", render: (v) => (
                  <StatusPill tone={accessStatusTone(v)}>{tc(v)}</StatusPill>
                )},
                { key: "technology_name",  label: "Technology",    render: (v) => v || "—" },
                { key: "is_active",        label: "Status",        render: (v) => (
                  <StatusPill tone={v ? "success" : "neutral"}>{v ? "Active" : "Inactive"}</StatusPill>
                )},
                { key: "created_at",       label: "Created",       render: fdt },
              ]}
              onRowClick={(row) => navigate(`/admin/environments/${row.id}`)}
            />
          )}
        </Panel>

        {showAdd && (
          <AddEnvironmentModal
            clientId={clientId}
            onClose={() => setShowAdd(false)}
            onCreated={handleCreated}
          />
        )}
      </div>
    </AdminLayout>
  );
}
