import React, { useCallback, useEffect, useRef, useState } from "react";
import { EmptyState, FormField, FormInput, FormSelect, LoadingState, Panel, useToast } from "../PortalShell";
import MitreTechniqueBadge from "./MitreTechniqueBadge";
import { mitre } from "../../api/mitreApi";

const CONFIDENCE_OPTS = [
  { value: "",    label: "— Confidence —" },
  { value: "100", label: "High (100)" },
  { value: "75",  label: "Medium (75)" },
  { value: "50",  label: "Low (50)" },
  { value: "25",  label: "Minimal (25)" },
];

const SOURCE_OPTS = [
  { value: "",        label: "— Source —" },
  { value: "manual",  label: "Manual" },
  { value: "auto",    label: "Auto-mapped" },
  { value: "sigma",   label: "Sigma rule" },
  { value: "analyst", label: "Analyst" },
];

export default function MitreMappingsPanel({ entityType, entityId }) {
  const toast = useToast();
  const [mappings, setMappings]   = useState([]);
  const [loading, setLoading]     = useState(true);
  const [error, setError]         = useState("");
  const [showForm, setShowForm]   = useState(false);
  const [autoMapping, setAutoMapping] = useState(false);
  const [autoError, setAutoError] = useState("");
  const autoAttempted = useRef("");

  const [techniqueId, setTechniqueId] = useState("");
  const [confidence,  setConfidence]  = useState("");
  const [source,      setSource]      = useState("manual");
  const [saving,      setSaving]      = useState(false);
  const [formError,   setFormError]   = useState("");

  const listFn = useCallback(entityType === "alert"
    ? () => mitre.listAlertMappings(entityId)
    : () => mitre.listCorrelationMappings(entityId), [entityId, entityType]);

  const createFn = useCallback(entityType === "alert"
    ? (data) => mitre.createAlertMapping(entityId, data)
    : (data) => mitre.createCorrelationMapping(entityId, data), [entityId, entityType]);

  const autoMapFn = useCallback(entityType === "alert"
    ? () => mitre.autoMapAlert(entityId)
    : () => mitre.autoMapCorrelation(entityId), [entityId, entityType]);

  const load = useCallback(() => {
    setLoading(true);
    listFn()
      .then((r) => { setMappings(r.data || []); setError(""); })
      .catch((e) => {
        if (e.response?.status === 404) { setMappings([]); setError(""); }
        else setError(e.response?.data?.detail || "Failed to load MITRE mappings.");
      })
      .finally(() => setLoading(false));
  }, [listFn]);

  useEffect(() => { load(); }, [load]);

  async function handleAdd() {
    if (!techniqueId.trim()) { setFormError("Technique ID is required."); return; }
    const payload = { technique_id: techniqueId.trim() };
    if (confidence) payload.confidence = parseInt(confidence, 10);
    if (source)     payload.source = source;

    setSaving(true);
    setFormError("");
    try {
      await createFn(payload);
      toast("Mapping added.", "success");
      setShowForm(false);
      setTechniqueId(""); setConfidence(""); setSource("manual");
      load();
    } catch (err) {
      setFormError(err.response?.data?.detail || "Failed to add mapping.");
    } finally {
      setSaving(false);
    }
  }

  const handleAutoMap = useCallback(async ({ notify = true } = {}) => {
    setAutoMapping(true);
    setAutoError("");
    try {
      await autoMapFn();
      if (notify) toast("Auto-mapping complete.", "success");
      await load();
    } catch (err) {
      const msg = err.response?.data?.detail || "Auto-mapping failed.";
      if (notify) toast(msg, "error");
      else setAutoError(msg);
    } finally {
      setAutoMapping(false);
    }
  }, [autoMapFn, load, toast]);

  useEffect(() => {
    const autoKey = `${entityType}:${entityId}`;
    if (
      loading
      || error
      || mappings.length > 0
      || autoMapping
      || autoAttempted.current === autoKey
    ) {
      return;
    }
    autoAttempted.current = autoKey;
    handleAutoMap({ notify: false });
  }, [autoMapping, entityId, entityType, error, handleAutoMap, loading, mappings.length]);

  return (
    <Panel
      title="MITRE ATT&CK mappings"
      actions={
        <div style={{ display: "flex", gap: ".4rem" }}>
          <button
            className="portal-button portal-button--secondary portal-button--sm"
            onClick={() => handleAutoMap()}
            disabled={autoMapping}
          >
            {autoMapping ? "Mapping…" : "Refresh mappings"}
          </button>
          <button
            className="portal-button portal-button--secondary portal-button--sm"
            onClick={() => { setShowForm((s) => !s); setFormError(""); }}
          >
            {showForm ? "Cancel" : "+ Add mapping"}
          </button>
        </div>
      }
    >
      {showForm && (
        <div style={{ marginBottom: "1rem", padding: "1rem", background: "var(--surface-2)", borderRadius: ".5rem" }}>
          {formError && <div className="login-error" style={{ marginBottom: ".75rem" }}>{formError}</div>}
          <FormField label="Technique ID" required hint="e.g. T1078 or T1078.001">
            <FormInput
              value={techniqueId}
              onChange={setTechniqueId}
              placeholder="T1078"
            />
          </FormField>
          <FormField label="Confidence">
            <FormSelect value={confidence} onChange={setConfidence} options={CONFIDENCE_OPTS} />
          </FormField>
          <FormField label="Source">
            <FormSelect value={source} onChange={setSource} options={SOURCE_OPTS} />
          </FormField>
          <button
            className="portal-button portal-button--primary portal-button--sm"
            onClick={handleAdd}
            disabled={saving}
          >
            {saving ? "Adding…" : "Add mapping"}
          </button>
        </div>
      )}

      {loading ? <LoadingState /> :
       autoMapping ? <LoadingState label="Mapping ATT&CK techniques automatically..." /> :
       error ? <div style={{ color: "var(--text-2)", fontSize: ".9rem" }}>{error}</div> :
       mappings.length === 0 ? (
         <EmptyState
           label="No MITRE mappings."
           detail={autoError || "Automatic mapping found no supported ATT&CK technique. Add a mapping manually if analyst review identifies one."}
         />
       ) : (
         <div style={{ display: "flex", flexDirection: "column", gap: ".5rem" }}>
           {mappings.map((m, i) => (
             <div key={m.id || i} style={{ display: "flex", alignItems: "center", gap: ".75rem", padding: ".5rem .75rem", background: "var(--surface-2)", borderRadius: ".4rem", flexWrap: "wrap" }}>
               <MitreTechniqueBadge techniqueId={m.technique_id} tactic={m.technique?.tactic || m.tactic} name={m.technique?.name || m.name} />
               {(m.technique?.tactic || m.tactic) && (
                 <span style={{ fontSize: ".82rem", color: "var(--text-2)" }}>{m.technique?.tactic || m.tactic}</span>
               )}
               {m.confidence != null && (
                 <span style={{ fontSize: ".82rem", color: "var(--text-2)" }}>Confidence: {m.confidence}%</span>
               )}
               {m.source && (
                 <span style={{ fontSize: ".78rem", color: "var(--text-2)", textTransform: "uppercase" }}>{m.source}</span>
               )}
             </div>
           ))}
         </div>
       )}
    </Panel>
  );
}
