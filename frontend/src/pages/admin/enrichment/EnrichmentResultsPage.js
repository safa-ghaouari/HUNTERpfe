import React, { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DataTable, EmptyState, ErrorState, FilterSelect, LoadingState,
  Modal, Panel, PortalPageHeader, SearchBar, StatusPill,
} from "../../../components/PortalShell";
import { enrichment } from "../../../services/enrichmentApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

const SECRET_KEY = /password|secret|token|key|credential|auth|bearer|apikey/i;
function sanitize(obj) {
  if (!obj || typeof obj !== "object") return obj;
  if (Array.isArray(obj)) return obj.map(sanitize);
  return Object.fromEntries(
    Object.entries(obj).map(([k, v]) => [k, SECRET_KEY.test(k) ? "[redacted]" : sanitize(v)])
  );
}

const PROVIDER_OPTS = [
  { value: "",             label: "All providers" },
  { value: "virustotal",   label: "VirusTotal" },
  { value: "abuseipdb",    label: "AbuseIPDB" },
  { value: "shodan",       label: "Shodan" },
  { value: "urlhaus",      label: "URLhaus" },
  { value: "otx",          label: "OTX" },
  { value: "passivetotal", label: "PassiveTotal" },
  { value: "cortex",       label: "Cortex" },
];

const STATUS_OPTS = [
  { value: "",              label: "All statuses" },
  { value: "success",       label: "Success" },
  { value: "failed",        label: "Failed" },
  { value: "rate_limited",  label: "Rate limited" },
  { value: "not_configured","label": "Not configured" },
  { value: "unavailable",   label: "Unavailable" },
  { value: "unsupported",   label: "Unsupported" },
];

const MALICIOUS_OPTS = [
  { value: "",      label: "All results" },
  { value: "true",  label: "Malicious" },
  { value: "false", label: "Clean" },
];

const STATUS_TONE = {
  success: "success", failed: "critical", rate_limited: "warning",
  not_configured: "neutral", unavailable: "neutral", unsupported: "neutral",
};

function ResultDetailModal({ result, onClose }) {
  if (!result) return null;
  const safeResult = sanitize(result.result || {});
  const safeRaw    = sanitize(result.raw_response || {});

  return (
    <Modal title="Enrichment result" onClose={onClose}>
      <div style={{ marginBottom: ".75rem" }}>
        <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
          <div>
            <div style={{ fontSize: ".78rem", color: "var(--text-2)", marginBottom: ".2rem" }}>Observable</div>
            <code style={{ fontSize: ".85rem" }}>{result.observable_value}</code>
          </div>
          <div>
            <div style={{ fontSize: ".78rem", color: "var(--text-2)", marginBottom: ".2rem" }}>Provider</div>
            <span style={{ fontSize: ".9rem" }}>{result.provider || "—"}</span>
          </div>
          {result.score != null && (
            <div>
              <div style={{ fontSize: ".78rem", color: "var(--text-2)", marginBottom: ".2rem" }}>Score</div>
              <span style={{ fontSize: ".9rem" }}>{result.score}</span>
            </div>
          )}
          {result.malicious != null && (
            <StatusPill tone={result.malicious ? "critical" : "success"}>
              {result.malicious ? "Malicious" : "Clean"}
            </StatusPill>
          )}
        </div>
        {result.summary && (
          <div style={{ padding: ".6rem .85rem", background: "var(--surface-2)", borderRadius: ".4rem", fontSize: ".9rem" }}>
            {result.summary}
          </div>
        )}
      </div>
      <div style={{ marginBottom: ".75rem" }}>
        <div style={{ fontSize: ".78rem", fontWeight: 700, textTransform: "uppercase", color: "var(--text-2)", marginBottom: ".4rem" }}>
          Result data (sanitized)
        </div>
        <pre style={{
          margin: 0, padding: ".75rem", background: "var(--surface-2)", borderRadius: ".4rem",
          fontSize: ".8rem", overflowX: "auto", whiteSpace: "pre-wrap", wordBreak: "break-all",
          maxHeight: "280px", overflow: "auto",
        }}>
          {JSON.stringify(safeResult, null, 2)}
        </pre>
      </div>
      {Object.keys(safeRaw).length > 0 && (
        <div>
          <div style={{ fontSize: ".78rem", fontWeight: 700, textTransform: "uppercase", color: "var(--text-2)", marginBottom: ".4rem" }}>
            Raw response (sanitized)
          </div>
          <pre style={{
            margin: 0, padding: ".75rem", background: "var(--surface-2)", borderRadius: ".4rem",
            fontSize: ".8rem", overflowX: "auto", whiteSpace: "pre-wrap", wordBreak: "break-all",
            maxHeight: "200px", overflow: "auto",
          }}>
            {JSON.stringify(safeRaw, null, 2)}
          </pre>
        </div>
      )}
    </Modal>
  );
}

export default function EnrichmentResultsPage() {
  const navigate = useNavigate();
  const [data, setData]       = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [search,    setSearch]    = useState("");
  const [provider,  setProvider]  = useState("");
  const [status,    setStatus]    = useState("");
  const [malicious, setMalicious] = useState("");
  const [selected,  setSelected]  = useState(null);

  const load = useCallback(() => {
    setLoading(true);
    const params = {};
    if (provider)          params.provider  = provider;
    if (status)            params.status    = status;
    if (malicious !== "")  params.malicious = malicious === "true";
    enrichment.listResults(params)
      .then((r) => { setData(r.data || []); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load enrichment results."))
      .finally(() => setLoading(false));
  }, [provider, status, malicious]);

  useEffect(() => { load(); }, [load]);

  const filtered = data.filter((r) => {
    if (!search) return true;
    const q = search.toLowerCase();
    return (
      (r.observable_value || "").toLowerCase().includes(q) ||
      (r.observable_type  || "").toLowerCase().includes(q) ||
      (r.provider         || "").toLowerCase().includes(q)
    );
  });

  return (
    <AdminLayout>
      <ResultDetailModal result={selected} onClose={() => setSelected(null)} />

      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Enrichment"
          title="Enrichment Results"
          subtitle={`${data.length} result${data.length !== 1 ? "s" : ""}`}
          actions={
            <button className="portal-button portal-button--secondary" onClick={() => navigate("/admin/enrichment/providers")}>
              Providers →
            </button>
          }
        />

        <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
          <SearchBar value={search} onChange={setSearch} placeholder="Search observable, provider…" />
          <FilterSelect value={provider}  onChange={setProvider}  options={PROVIDER_OPTS}  placeholder="Provider" />
          <FilterSelect value={status}    onChange={setStatus}    options={STATUS_OPTS}    placeholder="Status" />
          <FilterSelect value={malicious} onChange={setMalicious} options={MALICIOUS_OPTS} placeholder="Verdict" />
          <button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>
            Refresh
          </button>
        </div>

        {loading ? <LoadingState /> :
         error   ? <ErrorState label="Could not load results." detail={error} onRetry={load} /> :
         filtered.length === 0 ? (
           <EmptyState
             label="No enrichment results."
             detail={data.length === 0 ? "Run enrichment from an alert or correlation to see results here." : "Try clearing filters."}
           />
         ) : (
           <Panel>
             <DataTable
               rowKey="id"
               rows={filtered}
               columns={[
                 { key: "observable_value", label: "Observable",    render: (v) => <code style={{ fontSize: ".82rem" }}>{v || "—"}</code> },
                 { key: "observable_type",  label: "Type",          render: (v) => v || "—" },
                 { key: "provider",         label: "Provider",      render: (v) => v || "—" },
                 {
                   key: "status",
                   label: "Status",
                   render: (v) => v
                     ? <StatusPill tone={STATUS_TONE[v] || "neutral"}>{v.replaceAll("_", " ")}</StatusPill>
                     : "—",
                 },
                 {
                   key: "malicious",
                   label: "Verdict",
                   render: (v) => v == null ? "—" : (
                     <StatusPill tone={v ? "critical" : "success"}>{v ? "Malicious" : "Clean"}</StatusPill>
                   ),
                 },
                 { key: "score",      label: "Score",        render: (v) => v ?? "—" },
                 { key: "confidence", label: "Confidence",   render: (v) => v != null ? `${v}%` : "—" },
                 { key: "created_at", label: "Created",      render: fdt },
                 {
                   key: "id",
                   label: "Detail",
                   render: (_, row) => (
                     <button
                       className="portal-button portal-button--secondary portal-button--sm"
                       onClick={(e) => { e.stopPropagation(); setSelected(row); }}
                     >
                       View
                     </button>
                   ),
                 },
               ]}
             />
           </Panel>
         )}
      </div>
    </AdminLayout>
  );
}
