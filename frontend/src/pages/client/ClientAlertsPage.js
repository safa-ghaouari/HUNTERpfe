import React, { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import ClientLayout from "../../components/layouts/ClientLayout";
import {
  DataTable, EmptyState, ErrorState, FilterSelect, LoadingState,
  Panel, PortalPageHeader, SearchBar,
} from "../../components/PortalShell";
import AlertSeverityBadge from "../../components/alerts/AlertSeverityBadge";
import AlertStatusBadge from "../../components/alerts/AlertStatusBadge";
import { alerts } from "../../services/alertsApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

const SEVERITY_OPTS = [
  { value: "",         label: "All severities" },
  { value: "critical", label: "Critical" },
  { value: "high",     label: "High" },
  { value: "medium",   label: "Medium" },
  { value: "low",      label: "Low" },
  { value: "info",     label: "Info" },
];

const STATUS_OPTS = [
  { value: "",               label: "All statuses" },
  { value: "open",           label: "Open" },
  { value: "investigating",  label: "Investigating" },
  { value: "suspicious",     label: "Suspicious" },
  { value: "true_positive",  label: "Confirmed" },
  { value: "resolved",       label: "Resolved" },
  { value: "closed",         label: "Closed" },
];

export default function ClientAlertsPage() {
  const navigate = useNavigate();

  const [data, setData]       = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [search,   setSearch]   = useState("");
  const [severity, setSeverity] = useState("");
  const [status,   setStatus]   = useState("");

  const load = useCallback(() => {
    setLoading(true);
    const params = {};
    if (severity) params.severity = severity;
    if (status)   params.status   = status;

    alerts.clientList(params)
      .then((r) => { setData(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load alerts."))
      .finally(() => setLoading(false));
  }, [severity, status]);

  useEffect(() => { load(); }, [load]);

  const filtered = data.filter((a) => {
    if (!search) return true;
    const q = search.toLowerCase();
    return (a.title || "").toLowerCase().includes(q);
  });

  return (
    <ClientLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Security"
          title="My Alerts"
          subtitle={`${data.length} alert${data.length !== 1 ? "s" : ""}`}
        />

        <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
          <SearchBar value={search} onChange={setSearch} placeholder="Search alerts…" />
          <FilterSelect value={severity} onChange={setSeverity} options={SEVERITY_OPTS} placeholder="Severity" />
          <FilterSelect value={status}   onChange={setStatus}   options={STATUS_OPTS}   placeholder="Status" />
          <button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>
            Refresh
          </button>
        </div>

        {loading ? <LoadingState /> :
         error   ? <ErrorState label="Could not load alerts." detail={error} onRetry={load} /> :
         filtered.length === 0 ? (
           <EmptyState
             label="No alerts found."
             detail={data.length === 0 ? "You have no active security alerts." : "Try clearing filters."}
           />
         ) : (
           <Panel>
             <DataTable
               rowKey="id"
               rows={filtered}
               columns={[
                 { key: "title",              label: "Alert",              render: (v) => v || "—" },
                 { key: "severity",           label: "Severity",           render: (v) => <AlertSeverityBadge severity={v} /> },
                 { key: "status",             label: "Status",             render: (v) => <AlertStatusBadge status={v} /> },
                 { key: "recommended_action", label: "Recommended action", render: (v) => v || "—" },
                 { key: "created_at",         label: "Detected",           render: fdt },
               ]}
               onRowClick={(row) => navigate(`/client/alerts/${row.id}`)}
             />
           </Panel>
         )}
      </div>
    </ClientLayout>
  );
}
