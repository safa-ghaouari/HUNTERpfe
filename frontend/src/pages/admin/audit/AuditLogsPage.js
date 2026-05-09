import React, { useCallback, useEffect, useState } from "react";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DataTable, EmptyState, ErrorState, FilterSelect, LoadingState,
  Panel, PortalPageHeader, SearchBar,
} from "../../../components/PortalShell";
import AuditActionBadge from "../../../components/audit/AuditActionBadge";
import AuditDetailsModal from "../../../components/audit/AuditDetailsModal";
import { auditLogs } from "../../../services/auditApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }
function tc(v) {
  return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

const ACTION_OPTS = [
  { value: "", label: "All actions" },
  { value: "create",   label: "Create" },
  { value: "update",   label: "Update" },
  { value: "delete",   label: "Delete" },
  { value: "login",    label: "Login" },
  { value: "logout",   label: "Logout" },
  { value: "publish",  label: "Publish" },
  { value: "archive",  label: "Archive" },
  { value: "triage",   label: "Triage" },
  { value: "review",   label: "Review" },
  { value: "escalate", label: "Escalate" },
  { value: "run",      label: "Run" },
  { value: "export",   label: "Export" },
];

const ROLE_OPTS = [
  { value: "",           label: "All roles" },
  { value: "admin_soc",  label: "SOC Admin" },
  { value: "client",     label: "Client" },
  { value: "system",     label: "System" },
];

const RESOURCE_OPTS = [
  { value: "",             label: "All resource types" },
  { value: "alert",        label: "Alert" },
  { value: "report",       label: "Report" },
  { value: "hunt",         label: "Hunt" },
  { value: "client",       label: "Client" },
  { value: "connector",    label: "Connector" },
  { value: "sigma_rule",   label: "Sigma Rule" },
  { value: "correlation",  label: "Correlation" },
  { value: "user",         label: "User" },
];

const SECRET_KEY = /password|secret|token|key|credential|auth|bearer|apikey|private/i;

function safePreview(details) {
  if (!details || typeof details !== "object") return "";
  const safe = Object.entries(details)
    .filter(([k]) => !SECRET_KEY.test(k))
    .slice(0, 3)
    .map(([k, v]) => `${k}: ${String(v).slice(0, 30)}`)
    .join(" · ");
  return safe;
}

export default function AuditLogsPage() {
  const [data, setData]       = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [selected, setSelected] = useState(null);

  const [search,       setSearch]       = useState("");
  const [action,       setAction]       = useState("");
  const [actorRole,    setActorRole]    = useState("");
  const [resourceType, setResourceType] = useState("");

  const load = useCallback(() => {
    setLoading(true);
    const params = {};
    if (action)       params.action        = action;
    if (actorRole)    params.actor_role    = actorRole;
    if (resourceType) params.resource_type = resourceType;

    auditLogs.list(params)
      .then((r) => { setData(r.data || []); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load audit logs."))
      .finally(() => setLoading(false));
  }, [action, actorRole, resourceType]);

  useEffect(() => { load(); }, [load]);

  const filtered = data.filter((entry) => {
    if (!search) return true;
    const q = search.toLowerCase();
    return (
      (entry.actor         || "").toLowerCase().includes(q) ||
      (entry.action        || "").toLowerCase().includes(q) ||
      (entry.resource_type || "").toLowerCase().includes(q) ||
      (entry.resource_id   || "").toLowerCase().includes(q)
    );
  });

  return (
    <AdminLayout>
      <AuditDetailsModal entry={selected} onClose={() => setSelected(null)} />

      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="System"
          title="Audit Logs"
          subtitle={`${data.length} entr${data.length !== 1 ? "ies" : "y"}`}
          actions={
            <button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>
              Refresh
            </button>
          }
        />

        <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
          <SearchBar value={search} onChange={setSearch} placeholder="Search actor, action, resource…" />
          <FilterSelect value={action}       onChange={setAction}       options={ACTION_OPTS}   placeholder="Action" />
          <FilterSelect value={actorRole}    onChange={setActorRole}    options={ROLE_OPTS}     placeholder="Actor role" />
          <FilterSelect value={resourceType} onChange={setResourceType} options={RESOURCE_OPTS} placeholder="Resource type" />
        </div>

        {loading ? <LoadingState /> :
         error   ? <ErrorState label="Could not load audit logs." detail={error} onRetry={load} /> :
         filtered.length === 0 ? (
           <EmptyState
             label="No audit log entries."
             detail={data.length === 0 ? "Audit events are recorded automatically for sensitive actions." : "Try clearing filters."}
           />
         ) : (
           <Panel>
             <DataTable
               rowKey="id"
               rows={filtered}
               columns={[
                 {
                   key: "created_at",
                   label: "Timestamp",
                   render: (v, row) => fdt(v || row.timestamp),
                 },
                 {
                   key: "action",
                   label: "Action",
                   render: (v, row) => <AuditActionBadge action={v || row.event_type} />,
                 },
                 { key: "actor",         label: "Actor",         render: (v) => v || "—" },
                 { key: "actor_role",    label: "Role",          render: (v) => v ? tc(v) : "—" },
                 { key: "resource_type", label: "Resource type", render: (v) => v ? tc(v) : "—" },
                 {
                   key: "resource_id",
                   label: "Resource ID",
                   render: (v) => v
                     ? <code style={{ fontSize: ".78rem" }}>{v.length > 12 ? v.slice(0, 8) + "…" : v}</code>
                     : "—",
                 },
                 { key: "status",        label: "Status",        render: (v, row) => tc(v || row.outcome) || "—" },
                 {
                   key: "details",
                   label: "Preview",
                   render: (v) => {
                     const preview = safePreview(v);
                     return preview
                       ? <span style={{ fontSize: ".78rem", color: "var(--text-2)" }}>{preview}</span>
                       : "—";
                   },
                 },
                 {
                   key: "id",
                   label: "",
                   render: (_, row) => (
                     <button
                       className="portal-button portal-button--secondary portal-button--sm"
                       onClick={(e) => { e.stopPropagation(); setSelected(row); }}
                     >
                       Details
                     </button>
                   ),
                 },
               ]}
               onRowClick={(row) => setSelected(row)}
             />
           </Panel>
         )}
      </div>
    </AdminLayout>
  );
}
