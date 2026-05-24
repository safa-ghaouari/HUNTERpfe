import React, { useCallback, useEffect, useState } from "react";
import ClientLayout from "../../components/layouts/ClientLayout";
import {
  DataTable, DetailRow, Drawer, EmptyState, ErrorState, FilterSelect,
  LoadingState, Panel, PortalPageHeader, SearchBar, StatusPill,
} from "../../components/PortalShell";
import { iocs } from "../../api/iocsApi";

function tc(value) {
  return String(value || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

function fdt(value) {
  return value ? new Date(value).toLocaleString() : "-";
}

function severityTone(value) {
  return {
    critical: "critical",
    high: "warning",
    medium: "info",
    low: "success",
    info: "neutral",
  }[value] || "neutral";
}
function riskTone(value) {
  if (value == null) return "neutral";
  if (value >= 70) return "critical";
  if (value >= 40) return "warning";
  return "success";
}
function matchCount(indicator) {
  return (indicator.client_correlation_count || 0) + (indicator.client_alert_count || 0);
}
function lastClientSeen(indicator) {
  return indicator.client_last_matched_at || indicator.last_seen_at;
}
function displayType(indicator) {
  return tc(indicator.client_match_type || indicator.type);
}

const TYPE_OPTS = ["ip", "domain", "url", "md5", "sha1", "sha256", "email", "cve"]
  .map((value) => ({ value, label: value.toUpperCase() }));

const SEVERITY_OPTS = ["critical", "high", "medium", "low", "info"]
  .map((value) => ({ value, label: tc(value) }));

export default function ClientIoCsPage() {
  const [data, setData] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [typeFilter, setTypeFilter] = useState(null);
  const [severityFilter, setSeverityFilter] = useState(null);
  const [search, setSearch] = useState("");
  const [detail, setDetail] = useState(null);

  const load = useCallback(() => {
    setLoading(true);
    const params = {};
    if (typeFilter) params.type = typeFilter;
    if (severityFilter) params.severity = severityFilter;

    iocs.clientList(params)
      .then((response) => {
        setData(response.data || []);
        setError("");
      })
      .catch((err) => setError(err.response?.data?.detail || "Failed to load indicators."))
      .finally(() => setLoading(false));
  }, [typeFilter, severityFilter]);

  useEffect(() => { load(); }, [load]);

  const filtered = data.filter((indicator) => {
    if (!search) return true;
    const query = search.toLowerCase();
    return (
      (indicator.value || "").toLowerCase().includes(query) ||
      (indicator.value_normalized || "").toLowerCase().includes(query) ||
      (indicator.type || "").toLowerCase().includes(query) ||
      (indicator.source_type || "").toLowerCase().includes(query)
    );
  });

  return (
    <ClientLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Security"
          title="Threat Intelligence"
          subtitle={`${data.length} indicator${data.length !== 1 ? "s" : ""}`}
        />

        <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
          <SearchBar value={search} onChange={setSearch} placeholder="Search indicators..." />
          <FilterSelect value={typeFilter} onChange={setTypeFilter} options={TYPE_OPTS} placeholder="All types" />
          <FilterSelect value={severityFilter} onChange={setSeverityFilter} options={SEVERITY_OPTS} placeholder="All severities" />
          <button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>
            Refresh
          </button>
        </div>

        {loading ? <LoadingState /> :
         error ? <ErrorState label="Could not load indicators." detail={error} onRetry={load} /> :
         filtered.length === 0 ? (
           <EmptyState
             label="No indicators found."
             detail={data.length === 0 ? "Threat intel appears here after an indicator matches this client's alerts or correlation findings." : "Try clearing filters."}
           />
         ) : (
           <Panel>
             <DataTable
               rowKey="id"
               rows={filtered}
               onRowClick={setDetail}
               columns={[
                 { key: "value", label: "Indicator", render: (value) => value || "-" },
                 { key: "type", label: "Type", render: (_, row) => displayType(row) },
                 { key: "severity", label: "Severity", render: (value) => <StatusPill tone={severityTone(value)}>{tc(value)}</StatusPill> },
                 { key: "client_max_risk_score", label: "Risk", render: (value) => <StatusPill tone={riskTone(value)}>{value ?? "-"}</StatusPill> },
                 { key: "client_correlation_count", label: "Matches", render: (_, row) => matchCount(row) },
                 { key: "source_type", label: "Source", render: (value) => value || "-" },
                 { key: "client_last_matched_at", label: "Last seen", render: (_, row) => fdt(lastClientSeen(row)) },
               ]}
             />
           </Panel>
         )}
      </div>

      {detail ? (
        <Drawer title={detail.value || "Indicator"} onClose={() => setDetail(null)}>
          <div className="detail-section">
            <DetailRow label="Type" value={displayType(detail)} />
            <DetailRow label="Severity" value={<StatusPill tone={severityTone(detail.severity)}>{tc(detail.severity)}</StatusPill>} />
            <DetailRow label="TLP" value={<StatusPill tone="neutral">{detail.tlp?.toUpperCase() || "-"}</StatusPill>} />
            <DetailRow label="Confidence" value={detail.confidence != null ? `${detail.confidence}%` : "-"} />
            <DetailRow label="Source" value={detail.source_type} />
            <DetailRow label="Client matches" value={matchCount(detail)} />
            <DetailRow label="Linked alerts" value={detail.client_alert_count || 0} />
            <DetailRow label="Max risk score" value={detail.client_max_risk_score ?? "-"} />
            <DetailRow label="Normalized value" value={detail.value_normalized} mono />
            <DetailRow label="First seen" value={fdt(detail.first_seen_at)} />
            <DetailRow label="Last matched for client" value={fdt(detail.client_last_matched_at)} />
            <DetailRow label="Last seen in intel" value={fdt(detail.last_seen_at)} />
            {detail.description ? (
              <div className="detail-description">
                <div className="detail-json__label">Description</div>
                <p>{detail.description}</p>
              </div>
            ) : null}
            {detail.enrichment ? (
              <div className="detail-json">
                <div className="detail-json__label">Enrichment</div>
                <pre>{JSON.stringify(detail.enrichment, null, 2)}</pre>
              </div>
            ) : null}
          </div>
        </Drawer>
      ) : null}
    </ClientLayout>
  );
}
