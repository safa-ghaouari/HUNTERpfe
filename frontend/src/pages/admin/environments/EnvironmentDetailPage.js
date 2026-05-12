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

function accessStatusTone(s) {
  if (s === "connected")  return "success";
  if (s === "failed")     return "critical";
  if (s === "configured") return "warning";
  return "neutral";
}

const TABS = ["overview", "connectors"];

// ── Overview Tab ──────────────────────────────────────────────────────────────

function OverviewTab({ env, onCheckAccess, checking }) {
  const isWireguard = env.access_method === "wireguard";
  const isManual    = env.access_method === "manual";

  return (
    <>
      <Panel
        title="Environment details"
        actions={
          <button
            className="portal-button portal-button--secondary portal-button--sm"
            onClick={onCheckAccess}
            disabled={checking}
          >
            {checking ? "Checking…" : "Check access"}
          </button>
        }
      >
        <div className="detail-section">
          <DetailRow label="Name"             value={env.name} />
          <DetailRow label="Type"             value={tc(env.environment_type)} />
          <DetailRow label="Access method"    value={tc(env.access_method)} />
          <DetailRow
            label="Access status"
            value={
              <StatusPill tone={accessStatusTone(env.access_status)}>
                {tc(env.access_status || "unknown")}
              </StatusPill>
            }
          />
          {env.last_access_check_message && (
            <DetailRow label="Last check" value={env.last_access_check_message} />
          )}
          {env.last_access_check_at && (
            <DetailRow label="Checked at" value={fdt(env.last_access_check_at)} />
          )}
          <DetailRow label="Technology"       value={env.technology_name || "—"} />
          <DetailRow label="Description"      value={env.description || "—"} />
          <DetailRow label="Network scope"    value={env.network_scope || "—"} />
          <DetailRow label="Timezone"         value={env.timezone || "—"} />
          <DetailRow
            label="Status"
            value={
              <StatusPill tone={env.is_active ? "success" : "neutral"}>
                {env.is_active ? "Active" : "Inactive"}
              </StatusPill>
            }
          />
          <DetailRow label="Created"          value={fdt(env.created_at)} />
          <DetailRow label="Updated"          value={fdt(env.updated_at)} />
        </div>
      </Panel>

      {(isWireguard || isManual) && (
        <Panel title={isWireguard ? "WireGuard configuration" : "Manual access notes"}>
          <div className="detail-section">
            {isWireguard && (
              <>
                <DetailRow label="Interface"      value={env.wireguard_interface || "—"} mono />
                <DetailRow label="Network range"  value={env.network_range || "—"} mono />
                <DetailRow label="Gateway host"   value={env.gateway_host || "—"} mono />
              </>
            )}
            <DetailRow label="Notes" value={env.access_notes || "—"} />
          </div>
          {isWireguard && (
            <div style={{ marginTop: ".75rem", fontSize: ".85rem", color: "var(--text-2)", lineHeight: 1.5 }}>
              WireGuard tunnels must be configured on the HUNTER server by your infrastructure team.
              HUNTER only verifies reachability — it does not manage the VPN configuration.
            </div>
          )}
        </Panel>
      )}
    </>
  );
}

// ── Connectors Tab ────────────────────────────────────────────────────────────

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

// ── Access Check Result Panel ─────────────────────────────────────────────────

function AccessCheckPanel({ result }) {
  if (!result) return null;
  const tone = result.success ? "success" : "critical";
  return (
    <Panel title="Access check result">
      <div className="detail-section">
        <DetailRow
          label="Result"
          value={<StatusPill tone={tone}>{result.success ? "Reachable" : "Unreachable"}</StatusPill>}
        />
        <DetailRow label="Step"    value={tc(result.step || "")} />
        <DetailRow label="Message" value={result.message} />
        {result.checked_at && (
          <DetailRow label="Checked at" value={fdt(result.checked_at)} />
        )}
      </div>
    </Panel>
  );
}

// ── Main page ─────────────────────────────────────────────────────────────────

export default function EnvironmentDetailPage() {
  const { environmentId } = useParams();
  const navigate           = useNavigate();
  const toast              = useToast();
  const [searchParams, setSearchParams] = useSearchParams();

  const [env, setEnv]           = useState(null);
  const [loading, setLoading]   = useState(true);
  const [error, setError]       = useState("");
  const [checking, setChecking] = useState(false);
  const [checkResult, setCheckResult] = useState(null);

  const tabParam  = searchParams.get("tab");
  const [activeTab, setActiveTab] = useState(TABS.includes(tabParam) ? tabParam : "overview");

  function selectTab(tab) {
    setActiveTab(tab);
    setCheckResult(null);
    setSearchParams(tab !== "overview" ? { tab } : {}, { replace: true });
  }

  const loadEnv = useCallback(() => {
    setLoading(true);
    environments.get(environmentId)
      .then((r) => { setEnv(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Environment not found."))
      .finally(() => setLoading(false));
  }, [environmentId]);

  useEffect(() => { loadEnv(); }, [loadEnv]);

  async function handleCheckAccess() {
    setChecking(true);
    setCheckResult(null);
    try {
      const r = await environments.checkAccess(environmentId);
      setCheckResult(r.data);
      setEnv((prev) => prev ? {
        ...prev,
        access_status: r.data.status,
        last_access_check_status: r.data.status,
        last_access_check_message: r.data.message,
        last_access_check_at: r.data.checked_at,
      } : prev);
      toast(r.data.success ? "Network access confirmed." : "Network unreachable.", r.data.success ? "success" : "error");
    } catch (err) {
      const msg = err.response?.data?.detail || "Access check failed.";
      setCheckResult({ success: false, status: "failed", step: "network_access", message: msg });
      toast(msg, "error");
    } finally {
      setChecking(false);
    }
  }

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
          <ErrorState label="Could not load environment." detail={error} onRetry={loadEnv} />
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
          subtitle={`${tc(env.environment_type)} · ${tc(env.access_method)}${env.technology_name ? ` · ${env.technology_name}` : ""}`}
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

        {activeTab === "overview" && (
          <>
            <OverviewTab env={env} onCheckAccess={handleCheckAccess} checking={checking} />
            <AccessCheckPanel result={checkResult} />
          </>
        )}
        {activeTab === "connectors" && <ConnectorsTab envId={environmentId} />}
      </div>
    </AdminLayout>
  );
}
