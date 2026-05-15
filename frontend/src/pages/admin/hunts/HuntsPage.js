import React, { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DataTable, EmptyState, ErrorState, FilterSelect, LoadingState,
  Panel, PortalPageHeader, SearchBar,
} from "../../../components/PortalShell";
import HuntStatusBadge from "../../../components/hunts/HuntStatusBadge";
import { hunts } from "../../../services/huntsApi";
import { clients } from "../../../services/clientsApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }
function fid(v) { return v ? String(v).slice(0, 8) + "…" : "—"; }

const JOB_TYPE_LABELS = {
  full_hunt:   "Full hunt",
  collection:  "Collection",
  nlp:         "NLP",
  correlation: "Correlation",
  report_gen:  "Report gen",
};

const STATUS_OPTS = [
  { value: "",          label: "All statuses" },
  { value: "pending",   label: "Pending" },
  { value: "running",   label: "Running" },
  { value: "success",   label: "Success" },
  { value: "failed",    label: "Failed" },
  { value: "cancelled", label: "Cancelled" },
];

const TYPE_OPTS = [
  { value: "",            label: "All types" },
  { value: "full_hunt",   label: "Full hunt" },
  { value: "collection",  label: "Collection" },
  { value: "nlp",         label: "NLP" },
  { value: "correlation", label: "Correlation" },
  { value: "report_gen",  label: "Report gen" },
];

export default function HuntsPage() {
  const navigate = useNavigate();

  const [data, setData]         = useState([]);
  const [clientMap, setClientMap] = useState({});
  const [loading, setLoading]   = useState(true);
  const [error, setError]       = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [typeFilter, setTypeFilter]     = useState("");
  const [search, setSearch]             = useState("");

  const load = useCallback(() => {
    setLoading(true);
    const params = {};
    if (statusFilter) params.status = statusFilter;
    if (typeFilter)   params.type   = typeFilter;

    Promise.all([
      hunts.list(params),
      clients.list(),
    ])
      .then(([hr, cr]) => {
        setData(hr.data);
        const map = {};
        (cr.data || []).forEach((c) => { map[c.id] = c.name; });
        setClientMap(map);
        setError("");
      })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load hunts."))
      .finally(() => setLoading(false));
  }, [statusFilter, typeFilter]);

  useEffect(() => { load(); }, [load]);

  const filtered = data.filter((h) => {
    if (!search) return true;
    const q = search.toLowerCase();
    return (
      h.id.toLowerCase().includes(q) ||
      (clientMap[h.client_id] || "").toLowerCase().includes(q) ||
      (h.type || "").toLowerCase().includes(q) ||
      (h.params?.theme || "").toLowerCase().includes(q)
    );
  });

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Threat hunting"
          title="Hunts"
          subtitle={`${data.length} hunt${data.length !== 1 ? "s" : ""}`}
          actions={
            <div style={{ display: "flex", gap: ".6rem" }}>
              <button
                className="portal-button portal-button--secondary"
                onClick={() => navigate("/admin/hunts/new")}
              >
                Manual hunt
              </button>
              <button
                className="portal-button portal-button--primary"
                onClick={() => navigate("/admin/launch")}
              >
                Launch operation
              </button>
            </div>
          }
        />

        <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
          <SearchBar value={search} onChange={setSearch} placeholder="Search hunts…" />
          <FilterSelect value={statusFilter} onChange={setStatusFilter} options={STATUS_OPTS} placeholder="Status" />
          <FilterSelect value={typeFilter}   onChange={setTypeFilter}   options={TYPE_OPTS}   placeholder="Type" />
          <button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>
            Refresh
          </button>
        </div>

        {loading ? <LoadingState /> :
         error   ? <ErrorState label="Could not load hunts." detail={error} onRetry={load} /> :
         filtered.length === 0 ? (
           <EmptyState
             label="No hunts found."
             detail={data.length === 0 ? "Create your first hunt to start threat hunting." : "Try clearing filters."}
           />
         ) : (
           <Panel>
             <DataTable
               rowKey="id"
               rows={filtered}
               columns={[
                 { key: "id",           label: "ID",       render: (v) => <code style={{ fontSize: ".82rem" }}>{v.slice(0, 8)}…</code> },
                 { key: "type",         label: "Type",     render: (v) => JOB_TYPE_LABELS[v] || v || "—" },
                 { key: "client_id",    label: "Client",   render: (v) => clientMap[v] || fid(v) },
                 { key: "status",       label: "Status",   render: (v) => <HuntStatusBadge status={v} /> },
                 { key: "created_at",   label: "Created",  render: fdt },
                 { key: "started_at",   label: "Started",  render: fdt },
                 { key: "finished_at",  label: "Finished", render: fdt },
                 {
                   key: "result_summary",
                   label: "Results",
                   render: (v) => {
                     if (!v) return "—";
                     const parts = [];
                     if (v.alerts_created != null)  parts.push(`${v.alerts_created} alerts`);
                     if (v.iocs_extracted != null)   parts.push(`${v.iocs_extracted} IoCs`);
                     return parts.length ? parts.join(", ") : "—";
                   },
                 },
               ]}
               onRowClick={(row) => navigate(`/admin/hunts/${row.id}`)}
             />
           </Panel>
         )}
      </div>
    </AdminLayout>
  );
}
