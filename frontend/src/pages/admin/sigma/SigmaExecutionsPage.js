import React, { useCallback, useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DataTable, EmptyState, ErrorState, FilterSelect, LoadingState,
  Panel, PortalPageHeader, SearchBar, StatusPill,
} from "../../../components/PortalShell";
import { sigma } from "../../../services/sigmaApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }
function duration(start, end) {
  if (!start || !end) return "—";
  const ms = new Date(end) - new Date(start);
  if (ms < 1000) return `${ms}ms`;
  if (ms < 60000) return `${(ms / 1000).toFixed(1)}s`;
  return `${Math.round(ms / 60000)}m`;
}

const STATUS_OPTS = [
  { value: "",          label: "All statuses" },
  { value: "pending",   label: "Pending" },
  { value: "running",   label: "Running" },
  { value: "success",   label: "Success" },
  { value: "failed",    label: "Failed" },
  { value: "error",     label: "Error" },
  { value: "unavailable", label: "Unavailable" },
];

const STATUS_TONE = {
  pending: "neutral", running: "info", success: "success",
  failed: "critical", error: "critical", unavailable: "neutral",
};

export default function SigmaExecutionsPage() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const ruleIdParam = searchParams.get("rule_id");

  const [data, setData]       = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [search, setSearch]   = useState("");
  const [status, setStatus]   = useState("");

  const load = useCallback(() => {
    setLoading(true);
    const params = {};
    if (status)     params.status  = status;
    if (ruleIdParam) params.rule_id = ruleIdParam;
    sigma.listExecutions(params)
      .then((r) => { setData(r.data || []); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load executions."))
      .finally(() => setLoading(false));
  }, [status, ruleIdParam]);

  useEffect(() => { load(); }, [load]);

  const filtered = data.filter((e) => {
    if (!search) return true;
    const q = search.toLowerCase();
    return (
      (e.rule_title  || "").toLowerCase().includes(q) ||
      (e.rule_id     || "").toLowerCase().includes(q) ||
      (e.id          || "").toLowerCase().includes(q)
    );
  });

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Detection"
          title="Sigma Executions"
          subtitle={`${data.length} execution${data.length !== 1 ? "s" : ""}${ruleIdParam ? ` · Rule ${ruleIdParam.slice(0, 8)}…` : ""}`}
          actions={
            <button className="portal-button portal-button--secondary" onClick={() => navigate("/admin/sigma/rules")}>
              ← Rules
            </button>
          }
        />

        <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
          <SearchBar value={search} onChange={setSearch} placeholder="Search rule, ID…" />
          <FilterSelect value={status} onChange={setStatus} options={STATUS_OPTS} placeholder="Status" />
          <button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>
            Refresh
          </button>
        </div>

        {loading ? <LoadingState /> :
         error   ? <ErrorState label="Could not load executions." detail={error} onRetry={load} /> :
         filtered.length === 0 ? (
           <EmptyState
             label="No executions found."
             detail={data.length === 0 ? "Run a Sigma rule to see executions here." : "Try clearing filters."}
           />
         ) : (
           <Panel>
             <DataTable
               rowKey="id"
               rows={filtered}
               columns={[
                 { key: "rule_title",    label: "Rule",       render: (v, row) => v || row.rule_id || "—" },
                 {
                   key: "status",
                   label: "Status",
                   render: (v) => v
                     ? <StatusPill tone={STATUS_TONE[v] || "neutral"}>{v}</StatusPill>
                     : "—",
                 },
                 { key: "matches_count", label: "Matches",    render: (v) => v ?? "—" },
                 { key: "client_id",     label: "Client",     render: (v) => v ? v.slice(0, 8) + "…" : "—" },
                 { key: "backend",       label: "Backend",    render: (v) => v || "—" },
                 { key: "started_at",    label: "Started",    render: fdt },
                 { key: "finished_at",   label: "Duration",   render: (v, row) => duration(row.started_at, v) },
                 {
                   key: "error_message",
                   label: "Error",
                   render: (v) => v ? (
                     <span style={{ color: "var(--critical)", fontSize: ".82rem" }}>
                       {v.length > 60 ? v.slice(0, 60) + "…" : v}
                     </span>
                   ) : "—",
                 },
               ]}
             />
           </Panel>
         )}
      </div>
    </AdminLayout>
  );
}
