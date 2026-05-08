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
  { value: "production",  label: "Production" },
  { value: "staging",     label: "Staging" },
  { value: "development", label: "Development" },
  { value: "dmz",         label: "DMZ" },
  { value: "cloud",       label: "Cloud" },
  { value: "on_premise",  label: "On-Premise" },
  { value: "hybrid",      label: "Hybrid" },
  { value: "other",       label: "Other" },
];

function AddEnvironmentModal({ clientId, onClose, onCreated }) {
  const toast = useToast();
  const [name, setName]         = useState("");
  const [envType, setEnvType]   = useState("production");
  const [techName, setTechName] = useState("");
  const [description, setDesc]  = useState("");
  const [saving, setSaving]     = useState(false);
  const [error, setError]       = useState("");

  async function handleSubmit(e) {
    e.preventDefault();
    if (!name.trim()) { setError("Name is required."); return; }
    setSaving(true);
    setError("");
    try {
      const r = await environments.create(clientId, {
        name: name.trim(),
        environment_type: envType,
        technology_name: techName.trim() || undefined,
        description: description.trim() || undefined,
        is_active: true,
      });
      toast("Environment created.", "success");
      onCreated(r.data);
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to create environment.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal title="Add Environment" onClose={onClose} size="md">
      <form onSubmit={handleSubmit}>
        {error && <div className="login-error" style={{ marginBottom: "1rem" }}>{error}</div>}
        <FormField label="Name" required>
          <FormInput value={name} onChange={setName} placeholder="e.g. Production HQ" />
        </FormField>
        <FormField label="Environment type" required>
          <FormSelect value={envType} onChange={setEnvType} options={ENV_TYPE_OPTS} />
        </FormField>
        <FormField label="Technology / platform" hint="Optional — e.g. Microsoft 365, AWS">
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
  const navigate = useNavigate();
  const toast = useToast();

  const [client, setClient] = useState(null);
  const [data, setData]     = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]   = useState("");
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
    toast("Environment created.", "success");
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
                { key: "environment_type", label: "Type",       render: (v) => tc(v) },
                { key: "technology_name",  label: "Technology", render: (v) => v || "—" },
                { key: "is_active",        label: "Status",     render: (v) => <StatusPill tone={v ? "success" : "neutral"}>{v ? "Active" : "Inactive"}</StatusPill> },
                { key: "created_at",       label: "Created",    render: fdt },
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
