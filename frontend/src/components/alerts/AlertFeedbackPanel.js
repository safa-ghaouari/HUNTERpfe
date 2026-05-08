import React, { useCallback, useEffect, useState } from "react";
import {
  FormField, FormInput, FormSelect, FormTextarea, LoadingState, Panel, useToast,
} from "../PortalShell";
import AlertVerdictBadge from "./AlertVerdictBadge";
import { alerts } from "../../services/alertsApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

const VERDICT_OPTS = [
  { value: "true_positive",  label: "True Positive" },
  { value: "false_positive", label: "False Positive" },
  { value: "suspicious",     label: "Suspicious" },
  { value: "undetermined",   label: "Undetermined" },
];

export default function AlertFeedbackPanel({ alertId }) {
  const toast = useToast();
  const [feedback, setFeedback] = useState([]);
  const [loading, setLoading]   = useState(true);
  const [error, setError]       = useState("");
  const [showForm, setShowForm] = useState(false);

  const [verdict,    setVerdict]    = useState("undetermined");
  const [reason,     setReason]     = useState("");
  const [confidence, setConfidence] = useState("");
  const [notes,      setNotes]      = useState("");
  const [saving,     setSaving]     = useState(false);
  const [formError,  setFormError]  = useState("");

  const load = useCallback(() => {
    alerts.listFeedback(alertId)
      .then((r) => { setFeedback(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load feedback."))
      .finally(() => setLoading(false));
  }, [alertId]);

  useEffect(() => { load(); }, [load]);

  async function handleSubmit() {
    const payload = { verdict };
    if (reason.trim())  payload.reason     = reason.trim();
    if (confidence)     payload.confidence = parseInt(confidence, 10);
    if (notes.trim())   payload.notes      = notes.trim();

    setSaving(true);
    setFormError("");
    try {
      await alerts.submitFeedback(alertId, payload);
      toast("Feedback submitted.", "success");
      setShowForm(false);
      setVerdict("undetermined"); setReason(""); setConfidence(""); setNotes("");
      load();
    } catch (err) {
      setFormError(err.response?.data?.detail || "Failed to submit feedback.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <Panel
      title="Analyst feedback"
      actions={
        <button
          className="portal-button portal-button--secondary portal-button--sm"
          onClick={() => { setShowForm((s) => !s); setFormError(""); }}
        >
          {showForm ? "Cancel" : "+ Add feedback"}
        </button>
      }
    >
      {showForm && (
        <div style={{ marginBottom: "1.25rem", padding: "1rem", background: "var(--surface-2)", borderRadius: ".5rem" }}>
          {formError && <div className="login-error" style={{ marginBottom: ".75rem" }}>{formError}</div>}
          <FormField label="Verdict" required>
            <FormSelect value={verdict} onChange={setVerdict} options={VERDICT_OPTS} />
          </FormField>
          <FormField label="Reason">
            <FormInput value={reason} onChange={setReason} placeholder="Brief reason" />
          </FormField>
          <FormField label="Confidence (0–100)">
            <FormInput type="number" value={confidence} onChange={setConfidence} placeholder="0–100" />
          </FormField>
          <FormField label="Notes">
            <FormTextarea value={notes} onChange={setNotes} placeholder="Additional context…" rows={3} />
          </FormField>
          <button
            className="portal-button portal-button--primary portal-button--sm"
            onClick={handleSubmit}
            disabled={saving}
          >
            {saving ? "Submitting…" : "Submit feedback"}
          </button>
        </div>
      )}

      {loading ? <LoadingState /> :
       error   ? <div style={{ color: "var(--text-2)", fontSize: ".9rem" }}>{error}</div> :
       feedback.length === 0 ? (
         <div style={{ color: "var(--text-2)", fontSize: ".9rem" }}>No feedback yet.</div>
       ) : (
         <div style={{ display: "flex", flexDirection: "column", gap: ".6rem" }}>
           {feedback.map((fb) => (
             <div key={fb.id} style={{ padding: ".75rem", background: "var(--surface-2)", borderRadius: ".4rem" }}>
               <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: ".35rem" }}>
                 <AlertVerdictBadge verdict={fb.verdict} />
                 <span style={{ fontSize: ".8rem", color: "var(--text-2)" }}>{fdt(fb.created_at)}</span>
               </div>
               {fb.confidence != null && (
                 <div style={{ fontSize: ".85rem", color: "var(--text-2)" }}>Confidence: {fb.confidence}%</div>
               )}
               {fb.reason && <div style={{ fontSize: ".9rem", marginTop: ".25rem" }}>{fb.reason}</div>}
               {fb.notes && (
                 <div style={{ fontSize: ".85rem", color: "var(--text-2)", marginTop: ".25rem" }}>{fb.notes}</div>
               )}
             </div>
           ))}
         </div>
       )}
    </Panel>
  );
}
