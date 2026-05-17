import React, { useCallback, useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  EmptyState, ErrorState, FilterSelect, LoadingState,
  Panel, PortalPageHeader, SearchBar, StatusPill,
} from "../../../components/PortalShell";
import { audit } from "../../../services/auditApi";
import { clients } from "../../../services/clientsApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }
function iso(v) { return v ? new Date(v).toISOString().replace("T", " ").slice(0, 19) : "—"; }

const ACTION_TONE = {
  login:                  "neutral",
  logout:                 "neutral",
  login_failed:           "critical",
  client_created:         "success",
  client_updated:         "neutral",
  client_deleted:         "critical",
  hunt_launched:          "neutral",
  hunt_completed:         "success",
  hunt_failed:            "critical",
  alert_status_changed:   "warning",
  alert_triaged:          "neutral",
  alert_escalated:        "warning",
  alert_closed:           "success",
  report_generated:       "success",
  report_published:       "success",
  integration_saved:      "neutral",
  integration_disabled:   "warning",
  integration_tested:     "neutral",
  connector_created:      "success",
  connector_updated:      "neutral",
  connector_deleted:      "critical",
  sigma_rule_executed:    "neutral",
  retention_run:          "warning",
};

const RESOURCE_LINK = {
  hunt:        (id) => `/admin/hunts/${id}`,
  alert:       (id) => `/admin/alerts/${id}`,
  client:      (id) => `/admin/clients/${id}`,
  report:      (id) => `/admin/reports/${id}`,
  correlation: (id) => `/admin/correlations/${id}`,
  connector:   (id) => `/admin/connectors/${id}`,
  environment: (id) => `/admin/environments/${id}`,
};

const RESOURCE_OPTS = [
  { value: "",            label: "All resources" },
  { value: "client",      label: "Client" },
  { value: "hunt",        label: "Hunt" },
  { value: "alert",       label: "Alert" },
  { value: "report",      label: "Report" },
  { value: "correlation", label: "Correlation" },
  { value: "connector",   label: "Connector" },
  { value: "environment", label: "Environment" },
  { value: "integration", label: "Integration" },
  { value: "user",        label: "User" },
  { value: "source",      label: "Source" },
];

const ACTION_OPTS = [
  { value: "",                      label: "All actions" },
  { value: "login",                 label: "Login" },
  { value: "logout",                label: "Logout" },
  { value: "login_failed",          label: "Login failed" },
  { value: "client_created",        label: "Client created" },
  { value: "client_updated",        label: "Client updated" },
  { value: "client_deleted",        label: "Client deleted" },
  { value: "hunt_launched",         label: "Hunt launched" },
  { value: "hunt_completed",        label: "Hunt completed" },
  { value: "alert_status_changed",  label: "Alert status changed" },
  { value: "alert_triaged",         label: "Alert triaged" },
  { value: "alert_escalated",       label: "Alert escalated" },
  { value: "report_generated",      label: "Report generated" },
  { value: "report_published",      label: "Report published" },
  { value: "integration_saved",     label: "Integration saved" },
  { value: "integration_disabled",  label: "Integration disabled" },
  { value: "connector_created",     label: "Connector created" },
  { value: "connector_deleted",     label: "Connector deleted" },
  { value: "retention_run",         label: "Retention run" },
];

const PAGE_SIZE = 100;

function toIsoStart(dateStr) {
  return dateStr ? `${dateStr}T00:00:00Z` : "";
}
function toIsoEnd(dateStr) {
  return dateStr ? `${dateStr}T23:59:59Z` : "";
}

function csvCell(v) {
  if (v == null) return "";
  const s = String(v).replaceAll('"', '""');
  return `"${s}"`;
}

export default function AuditLogsPage() {
  const navigate = useNavigate();

  const [logs,    setLogs]    = useState([]);
  const [loading, setLoading] = useState(true);
  const [error,   setError]   = useState("");
  const [expanded, setExpanded] = useState(null);

  const [search,       setSearch]       = useState("");
  const [action,       setAction]       = useState("");
  const [resourceType, setResourceType] = useState("");
  const [clientId,     setClientId]     = useState("");
  const [dateFrom,     setDateFrom]     = useState("");
  const [dateTo,       setDateTo]       = useState("");

  const [offset,       setOffset]       = useState(0);

  const [clientOpts,   setClientOpts]   = useState([{ value: "", label: "All clients" }]);
  const [clientMap,    setClientMap]    = useState({});

  useEffect(() => {
    clients.list()
      .then((r) => {
        const list = r.data || [];
        const map = {};
        list.forEach((c) => { map[c.id] = c.name; });
        setClientMap(map);
        setClientOpts([
          { value: "", label: "All clients" },
          ...list.map((c) => ({ value: c.id, label: c.name })),
        ]);
      })
      .catch(() => {});
  }, []);

  const load = useCallback(() => {
    setLoading(true);
    const params = { limit: PAGE_SIZE, offset };
    if (action)       params.action        = action;
    if (resourceType) params.resource_type = resourceType;
    if (clientId)     params.client_id     = clientId;
    if (dateFrom)     params.date_from     = toIsoStart(dateFrom);
    if (dateTo)       params.date_to       = toIsoEnd(dateTo);

    audit.list(params)
      .then((r) => { setLogs(r.data || []); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load audit logs."))
      .finally(() => setLoading(false));
  }, [action, resourceType, clientId, dateFrom, dateTo, offset]);

  useEffect(() => { load(); }, [load]);

  // Reset to page 0 whenever any filter changes
  useEffect(() => { setOffset(0); }, [action, resourceType, clientId, dateFrom, dateTo]);

  const filtered = useMemo(() => {
    if (!search) return logs;
    const q = search.toLowerCase();
    return logs.filter((l) =>
      (l.action          || "").toLowerCase().includes(q) ||
      (l.actor_role      || "").toLowerCase().includes(q) ||
      (l.resource_type   || "").toLowerCase().includes(q) ||
      (l.resource_id     || "").toLowerCase().includes(q) ||
      (l.ip_address      || "").toLowerCase().includes(q) ||
      (l.actor_user_id   || "").toLowerCase().includes(q) ||
      (clientMap[l.client_id] || "").toLowerCase().includes(q)
    );
  }, [logs, search, clientMap]);

  const resetFilters = () => {
    setSearch(""); setAction(""); setResourceType(""); setClientId("");
    setDateFrom(""); setDateTo(""); setOffset(0);
  };

  const exportCsv = () => {
    const header = [
      "timestamp_utc","actor_user_id","actor_role","action",
      "resource_type","resource_id","client_id","client_name",
      "ip_address","user_agent","details_json",
    ].join(",");
    const rows = filtered.map((l) => [
      l.created_at, l.actor_user_id, l.actor_role, l.action,
      l.resource_type, l.resource_id, l.client_id, clientMap[l.client_id] || "",
      l.ip_address, l.user_agent, l.details ? JSON.stringify(l.details) : "",
    ].map(csvCell).join(","));
    const blob = new Blob([header + "\n" + rows.join("\n")], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `audit-logs-${new Date().toISOString().slice(0, 19).replaceAll(":", "")}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const openResource = (log) => {
    const fn = RESOURCE_LINK[log.resource_type];
    if (fn && log.resource_id) navigate(fn(log.resource_id));
  };

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Compliance"
          title="Audit Logs"
          subtitle="Immutable record of every privileged action across the platform."
        />

        <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
          <SearchBar
            value={search}
            onChange={setSearch}
            placeholder="Search action, role, resource, IP, user…"
          />
          <FilterSelect value={action}       onChange={setAction}       options={ACTION_OPTS}   placeholder="Action" />
          <FilterSelect value={resourceType} onChange={setResourceType} options={RESOURCE_OPTS} placeholder="Resource" />
          <FilterSelect value={clientId}     onChange={setClientId}     options={clientOpts}    placeholder="Client" />
          <input
            type="date" value={dateFrom} onChange={(e) => setDateFrom(e.target.value)}
            className="portal-input" style={{ maxWidth: 160 }} title="From date (UTC)"
          />
          <input
            type="date" value={dateTo} onChange={(e) => setDateTo(e.target.value)}
            className="portal-input" style={{ maxWidth: 160 }} title="To date (UTC)"
          />
          <button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>
            Refresh
          </button>
          <button className="portal-button portal-button--ghost portal-button--sm" onClick={resetFilters}>
            Reset
          </button>
          <button
            className="portal-button portal-button--secondary portal-button--sm"
            onClick={exportCsv}
            disabled={filtered.length === 0}
            title="Download visible rows as CSV"
          >
            Export CSV
          </button>
        </div>

        {loading ? <LoadingState /> :
         error   ? <ErrorState label="Could not load audit logs." detail={error} onRetry={load} /> :
         filtered.length === 0 ? (
           <EmptyState
             label="No audit entries match these filters."
             detail={logs.length === 0
               ? "No audit data yet — entries appear as soon as a privileged action is performed."
               : "Try clearing filters or widening the date range."}
           />
         ) : (
           <Panel title={`${filtered.length} entr${filtered.length === 1 ? "y" : "ies"}${logs.length === PAGE_SIZE ? " (page limit reached — narrow filters or paginate)" : ""}`}>
             <div style={{ overflowX: "auto" }}>
               <table style={{ width: "100%", borderCollapse: "collapse", fontSize: ".87rem" }}>
                 <thead>
                   <tr style={{ textAlign: "left", borderBottom: "1px solid var(--border)" }}>
                     <th style={{ padding: ".55rem .6rem" }}>Timestamp (UTC)</th>
                     <th style={{ padding: ".55rem .6rem" }}>Actor</th>
                     <th style={{ padding: ".55rem .6rem" }}>Action</th>
                     <th style={{ padding: ".55rem .6rem" }}>Resource</th>
                     <th style={{ padding: ".55rem .6rem" }}>Client</th>
                     <th style={{ padding: ".55rem .6rem" }}>IP</th>
                   </tr>
                 </thead>
                 <tbody>
                   {filtered.map((log) => {
                     const isOpen = expanded === log.id;
                     const hasResourceLink = !!(RESOURCE_LINK[log.resource_type] && log.resource_id);
                     return (
                       <React.Fragment key={log.id}>
                         <tr
                           style={{ borderBottom: "1px solid var(--border)", cursor: "pointer" }}
                           onClick={() => setExpanded(isOpen ? null : log.id)}
                         >
                           <td style={{ padding: ".5rem .6rem", fontFamily: "monospace", whiteSpace: "nowrap" }}>
                             {iso(log.created_at)}
                           </td>
                           <td style={{ padding: ".5rem .6rem", whiteSpace: "nowrap" }}>
                             <div style={{ fontFamily: "monospace", fontSize: ".78rem" }}>
                               {log.actor_user_id ? `${log.actor_user_id.slice(0, 8)}…` : "system"}
                             </div>
                             {log.actor_role && (
                               <div style={{ fontSize: ".7rem", color: "var(--text-2)" }}>{log.actor_role}</div>
                             )}
                           </td>
                           <td style={{ padding: ".5rem .6rem" }}>
                             <StatusPill tone={ACTION_TONE[log.action] || "neutral"}>{log.action}</StatusPill>
                           </td>
                           <td style={{ padding: ".5rem .6rem" }}>
                             {log.resource_type
                               ? (
                                 hasResourceLink ? (
                                   <a
                                     href="#"
                                     onClick={(e) => { e.stopPropagation(); e.preventDefault(); openResource(log); }}
                                     style={{ color: "var(--accent)" }}
                                   >
                                     {log.resource_type}:{(log.resource_id || "").slice(0, 8)}…
                                   </a>
                                 ) : (
                                   <span>{log.resource_type}{log.resource_id ? `:${log.resource_id.slice(0, 8)}…` : ""}</span>
                                 )
                               )
                               : "—"}
                           </td>
                           <td style={{ padding: ".5rem .6rem" }}>
                             {log.client_id ? (clientMap[log.client_id] || log.client_id.slice(0, 8) + "…") : "—"}
                           </td>
                           <td style={{ padding: ".5rem .6rem", fontFamily: "monospace", fontSize: ".78rem" }}>
                             {log.ip_address || "—"}
                           </td>
                         </tr>
                         {isOpen && (
                           <tr style={{ background: "var(--surface-2)" }}>
                             <td colSpan={6} style={{ padding: ".75rem 1rem" }}>
                               <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: ".5rem 1.5rem", marginBottom: ".5rem", fontSize: ".82rem" }}>
                                 <div><strong>Created (local):</strong> {fdt(log.created_at)}</div>
                                 <div><strong>Actor user ID:</strong> <span style={{ fontFamily: "monospace" }}>{log.actor_user_id || "—"}</span></div>
                                 <div><strong>Resource ID:</strong> <span style={{ fontFamily: "monospace" }}>{log.resource_id || "—"}</span></div>
                                 <div><strong>Client ID:</strong> <span style={{ fontFamily: "monospace" }}>{log.client_id || "—"}</span></div>
                                 <div style={{ gridColumn: "span 2" }}>
                                   <strong>User agent:</strong> <span style={{ fontSize: ".78rem", color: "var(--text-2)" }}>{log.user_agent || "—"}</span>
                                 </div>
                               </div>
                               <div style={{ fontSize: ".78rem", fontWeight: 600, marginBottom: ".25rem", color: "var(--text-2)", textTransform: "uppercase", letterSpacing: ".05em" }}>
                                 Details (sanitised)
                               </div>
                               <pre style={{ margin: 0, padding: ".6rem .8rem", background: "var(--surface)", borderRadius: 4, fontSize: ".78rem", maxHeight: 260, overflow: "auto" }}>
                                 {JSON.stringify(log.details || {}, null, 2)}
                               </pre>
                             </td>
                           </tr>
                         )}
                       </React.Fragment>
                     );
                   })}
                 </tbody>
               </table>
             </div>

             <div style={{ display: "flex", gap: ".5rem", alignItems: "center", marginTop: ".75rem", flexWrap: "wrap" }}>
               <button
                 className="portal-button portal-button--secondary portal-button--sm"
                 disabled={offset === 0}
                 onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
               >
                 ← Previous
               </button>
               <button
                 className="portal-button portal-button--secondary portal-button--sm"
                 disabled={logs.length < PAGE_SIZE}
                 onClick={() => setOffset(offset + PAGE_SIZE)}
               >
                 Next →
               </button>
               <span style={{ fontSize: ".82rem", color: "var(--text-2)" }}>
                 Showing rows {offset + 1}–{offset + logs.length}
                 {logs.length === PAGE_SIZE ? " (more available)" : ""}
               </span>
             </div>
           </Panel>
         )}
      </div>
    </AdminLayout>
  );
}
