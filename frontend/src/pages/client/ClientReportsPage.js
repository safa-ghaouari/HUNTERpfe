import React, { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import ClientLayout from "../../components/layouts/ClientLayout";
import {
  DataTable, EmptyState, ErrorState, FilterSelect, LoadingState,
  Panel, PortalPageHeader, SearchBar,
} from "../../components/PortalShell";
import ReportDownloadButton from "../../components/reports/ReportDownloadButton";
import { reports } from "../../services/reportsApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

const STATUS_OPTS = [
  { value: "",          label: "All" },
  { value: "ready",     label: "Ready" },
  { value: "generated", label: "Generated" },
];

export default function ClientReportsPage() {
  const navigate = useNavigate();

  const [data, setData]       = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [search, setSearch]   = useState("");
  const [status, setStatus]   = useState("");

  const load = useCallback(() => {
    setLoading(true);
    const params = {};
    if (status) params.status = status;
    reports.clientList(params)
      .then((r) => { setData(r.data || []); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load reports."))
      .finally(() => setLoading(false));
  }, [status]);

  useEffect(() => { load(); }, [load]);

  const filtered = data.filter((r) => {
    if (!search) return true;
    const q = search.toLowerCase();
    return (r.title || r.name || "").toLowerCase().includes(q);
  });

  return (
    <ClientLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Security"
          title="Reports"
          subtitle={`${data.length} report${data.length !== 1 ? "s" : ""}`}
        />

        <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
          <SearchBar value={search} onChange={setSearch} placeholder="Search reports…" />
          <FilterSelect value={status} onChange={setStatus} options={STATUS_OPTS} placeholder="Status" />
          <button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>
            Refresh
          </button>
        </div>

        {loading ? <LoadingState /> :
         error   ? <ErrorState label="Could not load reports." detail={error} onRetry={load} /> :
         filtered.length === 0 ? (
           <EmptyState
             label="No reports available."
             detail="Published security reports will appear here."
           />
         ) : (
           <Panel>
             <DataTable
               rowKey="id"
               rows={filtered}
               columns={[
                 { key: "title",        label: "Report",      render: (v, row) => v || row.name || "Untitled" },
                 { key: "published_at", label: "Published",   render: fdt },
                 { key: "created_at",   label: "Created",     render: fdt },
                 {
                   key: "id",
                   label: "Actions",
                   render: (id) => (
                     <div style={{ display: "flex", gap: ".3rem" }}>
                       <button
                         className="portal-button portal-button--secondary portal-button--sm"
                         onClick={(e) => { e.stopPropagation(); navigate(`/client/reports/${id}`); }}
                       >
                         View
                       </button>
                       <ReportDownloadButton
                         reportId={id}
                         clientMode
                         filename={`report-${id}.pdf`}
                       />
                     </div>
                   ),
                 },
               ]}
               onRowClick={(row) => navigate(`/client/reports/${row.id}`)}
             />
           </Panel>
         )}
      </div>
    </ClientLayout>
  );
}
