import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  EmptyState, FormField, FormInput, FormSelect, LoadingState, Panel, StatusPill, useToast,
} from "../PortalShell";
import { enrichment } from "../../api/enrichmentApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

const OBSERVABLE_TYPE_OPTS = [
  { value: "",       label: "— Type —" },
  { value: "ip",     label: "IP address" },
  { value: "domain", label: "Domain" },
  { value: "url",    label: "URL" },
  { value: "hash",   label: "File hash" },
  { value: "email",  label: "Email" },
  { value: "cve",    label: "CVE" },
];

const STATUS_TONE = {
  success:         "success",
  not_configured:  "neutral",
  unavailable:     "neutral",
  unsupported:     "neutral",
  rate_limited:    "warning",
  failed:          "critical",
};

function StatusBadge({ status }) {
  const tone = STATUS_TONE[status] || "neutral";
  const label = String(status || "—").replaceAll("_", " ");
  return <StatusPill tone={tone}>{label}</StatusPill>;
}

function errorMessage(error, fallback) {
  const detail = error.response?.data?.detail;
  return Array.isArray(detail) ? detail.map((item) => item.msg).join("; ") : detail || fallback;
}

export default function EnrichmentRunPanel({ entityType, entityId }) {
  const toast = useToast();
  const [results, setResults]   = useState([]);
  const [loading, setLoading]   = useState(true);
  const [error, setError]       = useState("");
  const [showForm, setShowForm] = useState(false);
  const [running, setRunning]   = useState(false);
  const [formError, setFormError] = useState("");
  const [autoRunning, setAutoRunning] = useState(false);
  const [autoMessage, setAutoMessage] = useState("");
  const autoAttempted = useRef("");

  const [obsType,  setObsType]  = useState("");
  const [obsValue, setObsValue] = useState("");
  const linkedEntity = entityType === "alert" || entityType === "correlation";

  const listFn = useCallback(() => {
    if (entityType === "alert") return enrichment.listAlertEnrichment(entityId);
    if (entityType === "correlation") return enrichment.listCorrelationEnrichment(entityId);
    return enrichment.listResults({ limit: 20 });
  }, [entityType, entityId]);

  const runFn = useCallback((payload) => {
    if (entityType === "alert") return enrichment.runAlertEnrichment(entityId, payload);
    if (entityType === "correlation") return enrichment.runCorrelationEnrichment(entityId, payload);
    return enrichment.run(payload);
  }, [entityType, entityId]);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const response = await listFn();
      const loadedResults = response.data || [];
      setResults(loadedResults);
      setError("");
      return loadedResults;
    } catch (e) {
      if (e.response?.status === 404) {
        setResults([]);
        setError("");
      } else {
        setError(e.response?.data?.detail || "Failed to load enrichment results.");
      }
      return null;
    } finally {
      setLoading(false);
    }
  }, [listFn]);

  useEffect(() => { load(); }, [load]);

  useEffect(() => {
    const autoKey = `${entityType}:${entityId}`;
    if (
      !linkedEntity
      || loading
      || error
      || results.length > 0
      || autoAttempted.current === autoKey
    ) {
      return undefined;
    }

    autoAttempted.current = autoKey;
    let cancelled = false;

    async function runAutomaticEnrichment() {
      setAutoRunning(true);
      setAutoMessage("");
      try {
        const response = await runFn({});
        if (!cancelled) {
          const automaticResults = response.data?.results || [];
          setResults(automaticResults);
          if (automaticResults.length === 0) {
            setAutoMessage("No automatic enrichment results were returned.");
          }
        }
      } catch (err) {
        if (!cancelled) {
          setAutoMessage(errorMessage(
            err,
            "No automatic enrichment is available for this record."
          ));
        }
      } finally {
        if (!cancelled) setAutoRunning(false);
      }
    }

    runAutomaticEnrichment();
    return () => { cancelled = true; };
  }, [entityId, entityType, error, linkedEntity, loading, results.length, runFn]);

  async function handleRun() {
    if (!obsType)        { setFormError("Observable type is required."); return; }
    if (!obsValue.trim()) { setFormError("Observable value is required."); return; }

    setRunning(true);
    setFormError("");
    try {
      const response = await runFn({ observable_type: obsType, observable_value: obsValue.trim() });
      setResults(response.data?.results || []);
      setAutoMessage("");
      toast("Enrichment complete.", "success");
      setShowForm(false);
      setObsType(""); setObsValue("");
    } catch (err) {
      setFormError(errorMessage(err, "Enrichment run failed."));
    } finally {
      setRunning(false);
    }
  }

  return (
    <Panel
      title="Enrichment"
      actions={
        <button
          className="portal-button portal-button--secondary portal-button--sm"
          onClick={() => { setShowForm((s) => !s); setFormError(""); }}
        >
          {showForm ? "Cancel" : "Custom enrichment"}
        </button>
      }
    >
      {showForm && (
        <div style={{ marginBottom: "1rem", padding: "1rem", background: "var(--surface-2)", borderRadius: ".5rem" }}>
          {formError && <div className="login-error" style={{ marginBottom: ".75rem" }}>{formError}</div>}
          <FormField label="Observable type" required>
            <FormSelect value={obsType} onChange={setObsType} options={OBSERVABLE_TYPE_OPTS} />
          </FormField>
          <FormField label="Observable value" required>
            <FormInput value={obsValue} onChange={setObsValue} placeholder="e.g. 1.2.3.4 or malware.exe hash" />
          </FormField>
          <button
            className="portal-button portal-button--primary portal-button--sm"
            onClick={handleRun}
            disabled={running}
          >
            {running ? "Running…" : "Submit"}
          </button>
        </div>
      )}

      {loading ? <LoadingState /> :
       autoRunning ? <LoadingState label="Enriching observable automatically..." /> :
       error ? <div style={{ color: "var(--text-2)", fontSize: ".9rem" }}>{error}</div> :
       results.length === 0 ? (
         <EmptyState
           label="No enrichment results."
           detail={
             autoMessage
             || (linkedEntity
               ? "Automatic enrichment runs for IP addresses, domains, URLs, hashes, CVEs, and email addresses. Use Custom enrichment to override the observable."
               : "Use Custom enrichment to analyse an observable.")
           }
         />
       ) : (
         <div style={{ display: "flex", flexDirection: "column", gap: ".5rem" }}>
           {results.map((r, i) => (
             <div key={r.id || i} style={{ padding: ".6rem .85rem", background: "var(--surface-2)", borderRadius: ".4rem" }}>
               <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: ".4rem", marginBottom: ".3rem" }}>
                 <div style={{ display: "flex", gap: ".4rem", alignItems: "center", flexWrap: "wrap" }}>
                   <code style={{ fontSize: ".82rem" }}>{r.observable_value || "—"}</code>
                   {r.observable_type && (
                     <span style={{ fontSize: ".78rem", color: "var(--text-2)", textTransform: "uppercase" }}>{r.observable_type}</span>
                   )}
                 </div>
                 <StatusBadge status={r.status} />
               </div>
               <div style={{ display: "flex", gap: "1rem", flexWrap: "wrap" }}>
                 {r.provider && (
                   <span style={{ fontSize: ".82rem", color: "var(--text-2)" }}>Provider: {r.provider}</span>
                 )}
                 {r.malicious != null && (
                   <StatusPill tone={r.malicious ? "critical" : "success"}>
                     {r.malicious ? "Malicious" : "Clean"}
                   </StatusPill>
                 )}
                 {r.score != null && (
                   <span style={{ fontSize: ".82rem", color: "var(--text-2)" }}>Score: {r.score}</span>
                 )}
                 {r.confidence != null && (
                   <span style={{ fontSize: ".82rem", color: "var(--text-2)" }}>Confidence: {r.confidence}%</span>
                 )}
               </div>
               {r.summary && (
                 <div style={{ fontSize: ".85rem", marginTop: ".3rem" }}>{r.summary}</div>
               )}
               {r.result?.signal_types?.length > 0 && (
                 <div style={{ fontSize: ".82rem", color: "var(--text-2)", marginTop: ".3rem" }}>
                   Signals: {r.result.signal_types.map((signal) => signal.replaceAll("_", " ")).join(", ")}
                 </div>
               )}
               {r.result?.observed_ips?.length > 0 && (
                 <div style={{ fontSize: ".82rem", color: "var(--text-2)", marginTop: ".2rem" }}>
                   Observed IPs: {r.result.observed_ips.join(", ")}
                 </div>
               )}
               {r.result?.recommendation && (
                 <div style={{ fontSize: ".82rem", color: "var(--text-2)", marginTop: ".3rem" }}>
                   Recommendation: {r.result.recommendation}
                 </div>
               )}
               <div style={{ fontSize: ".78rem", color: "var(--text-2)", marginTop: ".25rem" }}>{fdt(r.created_at)}</div>
             </div>
           ))}
         </div>
       )}
    </Panel>
  );
}
