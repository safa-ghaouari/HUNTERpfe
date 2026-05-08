import React, { useCallback, useEffect, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DataTable, DetailRow, EmptyState, ErrorState, LoadingState, Panel,
  PortalPageHeader, StatusPill, useToast,
} from "../../../components/PortalShell";
import { ConnectorStatusBadge } from "../../../components/connectors/ConnectorTypeBadge";
import { environments } from "../../../services/environmentsApi";

function tc(v) {
  return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}
function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

const TABS = ["overview", "connectors"];

function OverviewTab({ env }) {
  return (
    <Panel title="Environment details">
      <div className="detail-section">
        <DetailRow label="Name"          value={env.name} />
        <DetailRow label="Type"          value={tc(env.environment_type)} />
        <DetailRow label="Technology"    value={env.technology_name || "—"} />
        <DetailRow label="Description"   value={env.description || "—"} />
        <DetailRow label="Network scope" value={env.network_scope || "—"} />
        <DetailRow label="Timezone"      value={env.timezone || "—"} />
        <DetailRow label="Status"        value={<StatusPill tone={env.is_active ? "success" : "neutral"}>{env.is_active ? "Active" : "Inactive"}</StatusPill>} />
        <DetailRow label="Created"       value={fdt(env.created_at)} />
        <DetailRow label="Updated"       value={fdt(env.updated_at)} />
      </div>
    </Panel>
  );
}

function ConnectorsTab({ envId }) {
  const navigate = useNavigate();
  const [data, setData]       = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");

  const load = useCallback(() => {
    setLoading(true);
    environments.listConnectors(envId)
      .then((r) => { setData(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load connectors."))
      .finally(() => setLoading(false));
  }, [envId]);

  useEffect(() => { load(); }, [load]);

  return (
    <Panel
      title={`${data.length} connector${data.length !== 1 ? "s" : ""}`}
      actions={
        <button
          className="portal-button portal-button--primary"
          onClick={() => navigate(`/admin/environments/${envId}/connectors/new`)}
        >
          + Add connector
        </button>
      }
    >
      {loading ? <LoadingState /> :
       error   ? <ErrorState label="Could not load connectors." detail={error} onRetry={load} /> :
       data.length === 0 ? (
         <EmptyState
           label="No connectors yet."
           detail="Add a connector to start ingesting data into HUNTER."
         />
       ) : (
         <DataTable
           rowKey="id"
           rows={data}
           columns={[
             { key: "name",            label: "Name" },
             { key: "status",          label: "Status",   render: (v) => <ConnectorStatusBadge status={v} /> },
             { key: "connection_mode", label: "Mode",     render: (v) => tc(v) },
             { key: "base_url",        label: "Base URL", render: (v) => v || "—" },
             { key: "last_run_at",     label: "Last run", render: fdt },
           ]}
           onRowClick={(row) => navigate(`/admin/connectors/${row.id}`)}
         />
       )}
    </Panel>
  );
}

export default function EnvironmentDetailPage() {
  const { environmentId } = useParams();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const [env, setEnv]         = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");

  const tabParam  = searchParams.get("tab");
  const [activeTab, setActiveTab] = useState(TABS.includes(tabParam) ? tabParam : "overview");

  function selectTab(tab) {
    setActiveTab(tab);
    setSearchParams(tab !== "overview" ? { tab } : {}, { replace: true });
  }

  useEffect(() => {
    setLoading(true);
    environments.get(environmentId)
      .then((r) => { setEnv(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Environment not found."))
      .finally(() => setLoading(false));
  }, [environmentId]);

  if (loading) {
    return (
      <AdminLayout>
        <div className="portal-page-grid"><LoadingState /></div>
      </AdminLayout>
    );
  }

  if (error || !env) {
    return (
      <AdminLayout>
        <div className="portal-page-grid">
          <ErrorState label="Could not load environment." detail={error} onRetry={() => navigate(0)} />
        </div>
      </AdminLayout>
    );
  }

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Environments"
          title={env.name}
          subtitle={`${tc(env.environment_type)}${env.technology_name ? ` · ${env.technology_name}` : ""}`}
          actions={
            <button
              className="portal-button portal-button--secondary"
              onClick={() => navigate(`/admin/clients/${env.client_id}`)}
            >
              ← Back to client
            </button>
          }
        />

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

        {activeTab === "overview"    && <OverviewTab env={env} />}
        {activeTab === "connectors"  && <ConnectorsTab envId={environmentId} />}
      </div>
    </AdminLayout>
  );
}
