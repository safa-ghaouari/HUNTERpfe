import React, { useCallback, useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  ConfirmDialog, DataTable, EmptyState, ErrorState, FilterSelect,
  LoadingState, Panel, PortalPageHeader, SearchBar, useToast,
} from "../../../components/PortalShell";
import ReportStatusBadge from "../../../components/reports/ReportStatusBadge";
import ReportReviewStatusBadge from "../../../components/reports/ReportReviewStatusBadge";
import ReportVisibilityBadge from "../../../components/reports/ReportVisibilityBadge";
import ReportDownloadButton from "../../../components/reports/ReportDownloadButton";
import { reports } from "../../../services/reportsApi";
import { clients } from "../../../services/clientsApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

const STATUS_OPTS = [
  { value: "",           label: "All statuses" },
  { value: "draft",      label: "Draft" },
  { value: "generated",  label: "Generated" },
  { value: "processing", label: "Processing" },
  { value: "ready",      label: "Ready" },
  { value: "failed",     label: "Failed" },
  { value: "archived",   label: "Archived" },
];

const REVIEW_OPTS = [
  { value: "",               label: "All review statuses" },
  { value: "draft",          label: "Draft" },
  { value: "generated",      label: "Generated" },
  { value: "reviewed",       label: "Reviewed" },
  { value: "needs_revision", label: "Needs revision" },
  { value: "published",      label: "Published" },
];

const PUBLISHED_OPTS = [
  { value: "",      label: "All" },
  { value: "true",  label: "Published" },
  { value: "false", label: "Unpublished" },
];

const ARCHIVED_OPTS = [
  { value: "",      label: "All" },
  { value: "false", label: "Active only" },
  { value: "true",  label: "Archived only" },
];

export default function ReportsPage() {
  const navigate   = useNavigate();
  const toast      = useToast();
  const [searchParams] = useSearchParams();
  const huntIdParam    = searchParams.get("hunt_id");

  const [data, setData]         = useState([]);
  const [loading, setLoading]   = useState(true);
  const [error, setError]       = useState("");
  const [clientMap, setClientMap] = useState({});
  const [clientOpts, setClientOpts] = useState([{ value: "", label: "All clients" }]);

  const [search,    setSearch]    = useState("");
  const [status,    setStatus]    = useState("");
  const [review,    setReview]    = useState("");
  const [published, setPublished] = useState("");
  const [archived,  setArchived]  = useState("false");
  const [clientId,  setClientId]  = useState(() => searchParams.get("client_id") || "");

  const [generatingId, setGeneratingId] = useState(null);
  const [confirmGenerate, setConfirmGenerate] = useState(null);

  useEffect(() => {
    clients.list()
      .then((r) => {
        const list = r.data || [];
        const map  = {};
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
    const params = {};
    if (status)          params.status            = status;
    if (review)          params.review_status     = review;
    if (published !== "") params.published_to_client = published === "true";
    if (archived !== "")  params.archived           = archived === "true";
    if (clientId)        params.client_id          = clientId;
    if (huntIdParam)     params.hunt_id            = huntIdParam;

    reports.list(params)
      .then((r) => { setData(r.data || []); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load reports."))
      .finally(() => setLoading(false));
  }, [status, review, published, archived, clientId, huntIdParam]);

  useEffect(() => { load(); }, [load]);

  async function handleGenerate(report) {
    const needsConfirm = report.status === "generated" || report.status === "ready";
    if (needsConfirm) { setConfirmGenerate(report); return; }
    await doGenerate(report.id);
  }

  async function doGenerate(id) {
    setConfirmGenerate(null);
    setGeneratingId(id);
    try {
      await reports.generate(id);
      toast("Generation started.", "success");
      load();
    } catch (err) {
      toast(err.response?.data?.detail || "Generation failed.", "error");
    } finally {
      setGeneratingId(null);
    }
  }

  const filtered = data.filter((r) => {
    if (!search) return true;
    const q = search.toLowerCase();
    return (
      (r.title          || "").toLowerCase().includes(q) ||
      (r.name           || "").toLowerCase().includes(q) ||
      (r.id             || "").toLowerCase().includes(q) ||
      (clientMap[r.client_id] || "").toLowerCase().includes(q)
    );
  });

  return (
    <AdminLayout>
      {confirmGenerate && (
        <ConfirmDialog
          title="Regenerate report PDF?"
          message={`Report "${confirmGenerate.title || confirmGenerate.id}" already has a PDF. Regenerating will replace it. Continue?`}
          onConfirm={() => doGenerate(confirmGenerate.id)}
          onCancel={() => setConfirmGenerate(null)}
        />
      )}

      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Reporting"
          title="Reports"
          subtitle={`${data.length} report${data.length !== 1 ? "s" : ""}${huntIdParam ? ` · Hunt ${huntIdParam.slice(0, 8)}…` : ""}`}
        />

        <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
          <SearchBar value={search} onChange={setSearch} placeholder="Search title, ID, client…" />
          <FilterSelect value={status}    onChange={setStatus}    options={STATUS_OPTS}    placeholder="Status" />
          <FilterSelect value={review}    onChange={setReview}    options={REVIEW_OPTS}    placeholder="Review status" />
          <FilterSelect value={published} onChange={setPublished} options={PUBLISHED_OPTS} placeholder="Published" />
          <FilterSelect value={archived}  onChange={setArchived}  options={ARCHIVED_OPTS}  placeholder="Archived" />
          <FilterSelect value={clientId}  onChange={setClientId}  options={clientOpts}     placeholder="Client" />
          <button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>
            Refresh
          </button>
        </div>

        {loading ? <LoadingState /> :
         error   ? <ErrorState label="Could not load reports." detail={error} onRetry={load} /> :
         filtered.length === 0 ? (
           <EmptyState
             label="No reports found."
             detail={data.length === 0 ? "Reports are generated automatically from completed hunts." : "Try clearing filters."}
           />
         ) : (
           <Panel>
             <DataTable
               rowKey="id"
               rows={filtered}
               columns={[
                 { key: "title",             label: "Title",         render: (v, row) => v || row.name || <span style={{ color: "var(--text-2)" }}>Untitled</span> },
                 { key: "client_id",         label: "Client",        render: (v) => clientMap[v] || v || "—" },
                 { key: "status",            label: "Status",        render: (v) => <ReportStatusBadge status={v} /> },
                 { key: "review_status",     label: "Review",        render: (v) => <ReportReviewStatusBadge status={v} /> },
                 {
                   key: "published_to_client",
                   label: "Visibility",
                   render: (v, row) => <ReportVisibilityBadge publishedToClient={v} archived={row.archived} />,
                 },
                 { key: "created_at",        label: "Created",       render: fdt },
                 { key: "published_at",      label: "Published",     render: (v) => v ? fdt(v) : "—" },
                 {
                   key: "id",
                   label: "Actions",
                   render: (id, row) => (
                     <div style={{ display: "flex", gap: ".3rem", flexWrap: "nowrap" }}>
                       <button
                         className="portal-button portal-button--secondary portal-button--sm"
                         onClick={(e) => { e.stopPropagation(); navigate(`/admin/reports/${id}`); }}
                       >
                         View
                       </button>
                       <button
                         className="portal-button portal-button--secondary portal-button--sm"
                         disabled={generatingId === id}
                         onClick={(e) => { e.stopPropagation(); handleGenerate(row); }}
                       >
                         {generatingId === id ? "…" : "Generate"}
                       </button>
                       <ReportDownloadButton
                         reportId={id}
                         filename={`report-${id}.pdf`}
                         disabled={row.status !== "ready" && row.status !== "generated"}
                       />
                     </div>
                   ),
                 },
               ]}
               onRowClick={(row) => navigate(`/admin/reports/${row.id}`)}
             />
           </Panel>
         )}
      </div>
    </AdminLayout>
  );
}
