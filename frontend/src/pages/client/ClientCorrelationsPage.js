import React, { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import ClientLayout from "../../components/layouts/ClientLayout";
import {
  DataTable, EmptyState, ErrorState, FilterSelect, LoadingState,
  Panel, PortalPageHeader, SearchBar,
} from "../../components/PortalShell";
import CorrelationSeverityBadge from "../../components/correlations/CorrelationSeverityBadge";
import RiskScoreBadge from "../../components/correlations/RiskScoreBadge";
import { clientCorrelations } from "../../api/correlationApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

const SEVERITY_OPTS = [
  { value: "",         label: "All severities" },
  { value: "critical", label: "Critical" },
  { value: "high",     label: "High" },
  { value: "medium",   label: "Medium" },
  { value: "low",      label: "Low" },
  { value: "info",     label: "Info" },
];

export default function ClientCorrelationsPage() {
  const navigate = useNavigate();

  const [data, setData]       = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [search,   setSearch]   = useState("");
  const [severity, setSeverity] = useState("");

  const load = useCallback(() => {
    setLoading(true);
    const params = {};
    if (severity) params.severity = severity;
    clientCorrelations.list(params)
      .then((r) => { setData(r.data || []); setError(""); })
      .catch((e) => {
        if (e.response?.status === 404 || e.response?.status === 405) {
          setData([]);
          setError("not_available");
        } else {
          setError(e.response?.data?.detail || "Failed to load correlations.");
        }
      })
      .finally(() => setLoading(false));
  }, [severity]);

  useEffect(() => { load(); }, [load]);

  if (!loading && error === "not_available") {
    return (
      <ClientLayout>
        <div className="portal-page-grid">
          <PortalPageHeader eyebrow="Security" title="Threat Correlations" />
          <Panel>
            <EmptyState
              label="Correlation details not yet available."
              detail="Your SOC will publish correlation findings as part of your security reports. Check Reports for the latest analysis."
            />
          </Panel>
        </div>
      </ClientLayout>
    );
  }

  const filtered = data.filter((c) => {
    if (!search) return true;
    const q = search.toLowerCase();
    return (
      (c.matched_value  || "").toLowerCase().includes(q) ||
      (c.match_type     || "").toLowerCase().includes(q) ||
      (c.recommendation || "").toLowerCase().includes(q)
    );
  });

  return (
    <ClientLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Security"
          title="Threat Correlations"
          subtitle={`${data.length} finding${data.length !== 1 ? "s" : ""}`}
        />

        <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
          <SearchBar value={search} onChange={setSearch} placeholder="Search observable, type…" />
          <FilterSelect value={severity} onChange={setSeverity} options={SEVERITY_OPTS} placeholder="Severity" />
          <button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>
            Refresh
          </button>
        </div>

        {loading ? <LoadingState /> :
         error && error !== "not_available" ? <ErrorState label="Could not load correlations." detail={error} onRetry={load} /> :
         filtered.length === 0 ? (
           <EmptyState
             label={data.length === 0 ? "No threat correlations — environment clean." : "No correlations found."}
             detail={data.length === 0
               ? "Your environment has been analyzed against collected threat intelligence and no indicators matched your telemetry. Correlations appear here only when a threat indicator is actually seen in your data."
               : "Try clearing filters."}
           />
         ) : (
           <Panel>
             <DataTable
               rowKey="id"
               rows={filtered}
               columns={[
                 { key: "matched_value",  label: "Observable",   render: (v) => <code style={{ fontSize: ".82rem" }}>{v || "—"}</code> },
                 { key: "match_type",     label: "Type",         render: (v) => v || "—" },
                 { key: "severity",       label: "Severity",     render: (v) => <CorrelationSeverityBadge severity={v} /> },
                 { key: "risk_score",     label: "Risk score",   render: (v) => <RiskScoreBadge score={v} /> },
                 { key: "recommendation", label: "Recommendation", render: (v) => v ? v.slice(0, 60) + (v.length > 60 ? "…" : "") : "—" },
                 { key: "first_seen",     label: "First seen",   render: fdt },
                 { key: "last_seen",      label: "Last seen",    render: fdt },
               ]}
               onRowClick={(row) => navigate(`/client/correlations/${row.id}`)}
             />
           </Panel>
         )}
      </div>
    </ClientLayout>
  );
}
