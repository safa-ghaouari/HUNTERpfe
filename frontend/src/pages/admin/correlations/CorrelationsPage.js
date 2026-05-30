import React, { useCallback, useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DataTable, EmptyState, ErrorState, FilterSelect, LoadingState,
  Panel, PortalPageHeader, SearchBar,
} from "../../../components/PortalShell";
import CorrelationSeverityBadge from "../../../components/correlations/CorrelationSeverityBadge";
import RiskScoreBadge from "../../../components/correlations/RiskScoreBadge";
import { correlations } from "../../../api/correlationApi";
import { hunting } from "../../../api/huntsApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

const SEVERITY_OPTS = [
  { value: "",         label: "All severities" },
  { value: "critical", label: "Critical" },
  { value: "high",     label: "High" },
  { value: "medium",   label: "Medium" },
  { value: "low",      label: "Low" },
  { value: "info",     label: "Info" },
];

const MATCH_TYPE_OPTS = [
  { value: "",             label: "All match types" },
  { value: "ip",           label: "IP" },
  { value: "domain",       label: "Domain" },
  { value: "url",          label: "URL" },
  { value: "hash",         label: "Hash" },
  { value: "cve",          label: "CVE" },
  { value: "email",        label: "Email" },
  { value: "mitre",        label: "MITRE" },
  { value: "multi_source", label: "Multi-source" },
];

export default function CorrelationsPage() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();

  const [data, setData]       = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [search, setSearch]   = useState("");
  const [severity, setSeverity]   = useState("");
  const [matchType, setMatchType] = useState("");

  // Pre-populate filters from query params (e.g. from hunt results)
  const huntIdParam   = searchParams.get("hunt_id");
  const clientIdParam = searchParams.get("client_id");

  // When scoped to a hunt that produced no findings, we load the hunt's own
  // result_summary so the empty state can prove the hunt actually RAN and
  // searched the client's data (vs. looking like it never executed).
  const [huntSummary, setHuntSummary] = useState(null);

  const load = useCallback(() => {
    setLoading(true);
    const params = {};
    if (severity)  params.severity   = severity;
    if (matchType) params.match_type = matchType;
    if (huntIdParam)   params.hunt_id   = huntIdParam;
    if (clientIdParam) params.client_id = clientIdParam;

    correlations.list(params)
      .then((r) => { setData(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load correlations."))
      .finally(() => setLoading(false));
  }, [severity, matchType, huntIdParam, clientIdParam]);

  useEffect(() => { load(); }, [load]);

  // Fetch the hunt's result_summary only when scoped to a hunt, so we can show
  // its real run stats in the no-findings state.
  useEffect(() => {
    if (!huntIdParam) { setHuntSummary(null); return; }
    hunting.get(huntIdParam)
      .then((r) => setHuntSummary(r.data?.result_summary || null))
      .catch(() => setHuntSummary(null));
  }, [huntIdParam]);

  const filtered = data.filter((c) => {
    if (!search) return true;
    const q = search.toLowerCase();
    return (
      (c.matched_value || "").toLowerCase().includes(q) ||
      (c.match_type   || "").toLowerCase().includes(q) ||
      (c.client_name  || "").toLowerCase().includes(q) ||
      (c.source_external || "").toLowerCase().includes(q)
    );
  });

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Intelligence"
          title="Correlations"
          subtitle={`${data.length} finding${data.length !== 1 ? "s" : ""}${huntIdParam ? ` · Hunt ${huntIdParam.slice(0, 8)}…` : ""}`}
        />

        <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
          <SearchBar value={search} onChange={setSearch} placeholder="Search matched value…" />
          <FilterSelect value={severity}  onChange={setSeverity}  options={SEVERITY_OPTS}   placeholder="Severity" />
          <FilterSelect value={matchType} onChange={setMatchType} options={MATCH_TYPE_OPTS} placeholder="Match type" />
          <button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>
            Refresh
          </button>
        </div>

        {loading ? <LoadingState /> :
         error   ? <ErrorState label="Could not load correlations." detail={error} onRetry={load} /> :
         filtered.length === 0 ? (
           huntIdParam && data.length === 0 && huntSummary ? (
             <NoMatchPanel summary={huntSummary} huntId={huntIdParam} />
           ) : (
             <EmptyState
               label="No correlations found."
               detail={data.length === 0 ? "Run a hunt or correlation job to see findings here." : "Try clearing filters."}
             />
           )
         ) : (
           <Panel>
             <DataTable
               rowKey="id"
               rows={filtered}
               columns={[
                 { key: "client_name",    label: "Client",           render: (v) => v || "—" },
                 { key: "matched_value",  label: "Indicator (IoC)",  render: (v) => <code style={{ fontSize: ".82rem" }}>{v || "—"}</code> },
                 { key: "match_type",     label: "Type",             render: (v) => v || "—" },
                 { key: "source_external",label: "Collected from (CTI)",  render: (v) => v || "—" },
                 { key: "source_internal",label: "Seen in client data",   render: (v) => v ? <code style={{ fontSize: ".78rem" }}>{v}</code> : "—" },
                 { key: "risk_score",     label: "Match score",      render: (v) => <RiskScoreBadge score={v} /> },
                 { key: "confidence",     label: "Confidence",       render: (v) => v != null ? `${v}%` : "—" },
                 { key: "severity",       label: "Severity",         render: (v) => <CorrelationSeverityBadge severity={v} /> },
                 { key: "frequency",      label: "Hits",             render: (v) => v ?? "—" },
                 { key: "last_seen",      label: "Last seen",        render: fdt },
               ]}
               onRowClick={(row) => navigate(`/admin/correlations/${row.id}`)}
             />
           </Panel>
         )}
      </div>
    </AdminLayout>
  );
}

/**
 * Shown when a hunt-scoped Correlations view has zero findings. Reads the
 * hunt's real result_summary so a clean environment is clearly distinguished
 * from "correlation never ran". No fabricated data — all numbers come from the
 * hunt job itself.
 */
function NoMatchPanel({ summary, huntId }) {
  const iocs    = summary.correlation_iocs ?? summary.iocs_extracted ?? 0;
  const ingested = summary.logs_ingested ?? 0;
  const items   = summary.items_processed ?? 0;
  const reason  = summary.correlation_zero_match_reason || summary.zero_match_reason;
  const iocTypes = summary.correlation_ioc_types || {};
  const typeList = Object.entries(iocTypes).map(([t, n]) => `${n} ${t.toUpperCase()}`).join(", ");

  return (
    <Panel>
      <div style={{ padding: "1.25rem 1.5rem" }}>
        <div style={{ display: "flex", alignItems: "center", gap: ".6rem", marginBottom: ".6rem" }}>
          <span style={{ fontSize: "1.1rem" }}>✓</span>
          <strong style={{ fontSize: "1.02rem" }}>Correlation ran — no matches.</strong>
        </div>
        <p style={{ margin: "0 0 .9rem", color: "var(--text-muted, #94a3b8)", lineHeight: 1.5 }}>
          This hunt executed and searched the client&apos;s telemetry; none of the
          collected indicators overlapped the environment. An empty result here means
          the environment looks clean for this hypothesis — not that correlation failed to run.
        </p>
        <ul style={{ margin: 0, paddingLeft: "1.1rem", lineHeight: 1.7, fontSize: ".9rem" }}>
          <li><strong>{iocs}</strong> indicator(s) correlated{typeList ? <> ({typeList})</> : null}</li>
          <li><strong>{ingested}</strong> client log record(s) ingested · <strong>{items}</strong> intel item(s) processed</li>
          <li><strong>0</strong> finding(s) created</li>
          {reason ? (
            <li style={{ color: "var(--text-muted, #94a3b8)" }}>Reason: {reason}</li>
          ) : null}
        </ul>
        <div style={{ marginTop: ".9rem", fontSize: ".82rem", color: "var(--text-muted, #94a3b8)" }}>
          Hunt {String(huntId).slice(0, 8)}…
        </div>
      </div>
    </Panel>
  );
}
