import React, { useState } from "react";
import {
  FormField, FormInput, FormSelect, FormTextarea, Panel, useToast,
} from "../PortalShell";
import { alerts } from "../../services/alertsApi";

const STATUS_OPTS = [
  { value: "",               label: "— Keep current —" },
  { value: "open",           label: "Open" },
  { value: "investigating",  label: "In Triage" },
  { value: "suspicious",     label: "Suspicious" },
  { value: "true_positive",  label: "True Positive" },
  { value: "false_positive", label: "False Positive" },
  { value: "escalated",      label: "Escalated" },
  { value: "resolved",       label: "Resolved" },
  { value: "closed",         label: "Closed" },
];

const VERDICT_OPTS = [
  { value: "",               label: "— Keep current —" },
  { value: "true_positive",  label: "True Positive" },
  { value: "false_positive", label: "False Positive" },
  { value: "suspicious",     label: "Suspicious" },
  { value: "undetermined",   label: "Undetermined" },
];

const MODES = [
  { key: "triage",   label: "Update triage" },
  { key: "note",     label: "Add note" },
  { key: "escalate", label: "Escalate" },
  { key: "close",    label: "Close" },
];

export default function AlertTriagePanel({ alert, onUpdated, prefillSuggestion }) {
  const toast = useToast();
  const [mode, setMode] = useState("triage");
  const [error, setError] = useState("");

  // Triage form state
  const [status,      setStatus]      = useState("");
  const [verdict,     setVerdict]     = useState("");
  const [confidence,  setConfidence]  = useState("");
  const [analystNote, setAnalystNote] = useState("");
  const [fpReason,    setFpReason]    = useState("");
  const [recAction,   setRecAction]   = useState("");

  // Note form state
  const [noteText, setNoteText] = useState("");

  // Escalate form state
  const [caseId,  setCaseId]  = useState("");
  const [escNote, setEscNote] = useState("");

  // Close form state
  const [closeReason, setCloseReason] = useState("");

  const [saving, setSaving] = useState(false);

  // Apply suggestion from VerdictSuggestionCard
  React.useEffect(() => {
    if (prefillSuggestion) {
      setVerdict(prefillSuggestion.suggested_verdict || "");
      setConfidence(String(prefillSuggestion.confidence || ""));
      setMode("triage");
    }
  }, [prefillSuggestion]);

  function switchMode(m) {
    setMode(m);
    setError("");
  }

  async function handleTriage() {
    const payload = {};
    if (status)      payload.status           = status;
    if (verdict)     payload.verdict          = verdict;
    if (confidence)  payload.confidence_score = parseInt(confidence, 10);
    if (analystNote) payload.analyst_note     = analystNote.trim();
    if (fpReason)    payload.false_positive_reason = fpReason.trim();
    if (recAction)   payload.recommended_action    = recAction.trim();

    if (Object.keys(payload).length === 0) { setError("No changes to save."); return; }

    setSaving(true);
    setError("");
    try {
      const r = await alerts.triage(alert.id, payload);
      toast("Triage updated.", "success");
      onUpdated(r.data);
      setStatus(""); setVerdict(""); setConfidence(""); setAnalystNote(""); setFpReason(""); setRecAction("");
    } catch (err) {
      const detail = err.response?.data?.detail;
      setError(Array.isArray(detail) ? detail.map((d) => d.msg).join("; ") : detail || "Failed to save.");
    } finally {
      setSaving(false);
    }
  }

  async function handleNote() {
    if (!noteText.trim()) { setError("Note cannot be empty."); return; }
    setSaving(true);
    setError("");
    try {
      const r = await alerts.addNote(alert.id, noteText.trim());
      toast("Note added.", "success");
      onUpdated(r.data);
      setNoteText("");
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to add note.");
    } finally {
      setSaving(false);
    }
  }

  async function handleEscalate() {
    if (!caseId.trim()) { setError("Case ID is required."); return; }
    setSaving(true);
    setError("");
    try {
      const payload = { case_id: caseId.trim() };
      if (escNote.trim()) payload.note = escNote.trim();
      const r = await alerts.escalate(alert.id, payload);
      toast("Alert escalated.", "success");
      onUpdated(r.data);
      setCaseId(""); setEscNote("");
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to escalate.");
    } finally {
      setSaving(false);
    }
  }

  async function handleClose() {
    setSaving(true);
    setError("");
    try {
      const payload = {};
      if (closeReason.trim()) payload.reason = closeReason.trim();
      const r = await alerts.close(alert.id, payload);
      toast("Alert closed.", "success");
      onUpdated(r.data);
      setCloseReason("");
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to close alert.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <Panel title="Triage actions">
      <div style={{ display: "flex", gap: ".3rem", flexWrap: "wrap", marginBottom: "1rem" }}>
        {MODES.map((m) => (
          <button
            key={m.key}
            type="button"
            className={`portal-button portal-button--sm ${mode === m.key ? "portal-button--primary" : "portal-button--secondary"}`}
            onClick={() => switchMode(m.key)}
          >
            {m.label}
          </button>
        ))}
      </div>

      {error && <div className="login-error" style={{ marginBottom: "1rem" }}>{error}</div>}

      {mode === "triage" && (
        <>
          <FormField label="Status">
            <FormSelect value={status} onChange={setStatus} options={STATUS_OPTS} />
          </FormField>
          <FormField label="Verdict">
            <FormSelect value={verdict} onChange={setVerdict} options={VERDICT_OPTS} />
          </FormField>
          <FormField label="Confidence (0–100)">
            <FormInput type="number" value={confidence} onChange={setConfidence} placeholder="0–100" />
          </FormField>
          <FormField label="Analyst note" hint="Internal only — not shown to the client.">
            <FormTextarea value={analystNote} onChange={setAnalystNote} placeholder="Investigation note…" rows={3} />
          </FormField>
          {verdict === "false_positive" && (
            <FormField label="False positive reason">
              <FormInput value={fpReason} onChange={setFpReason} placeholder="Why is this a false positive?" />
            </FormField>
          )}
          <FormField label="Recommended action">
            <FormInput value={recAction} onChange={setRecAction} placeholder="Steps for remediation…" />
          </FormField>
          <button
            className="portal-button portal-button--primary portal-button--sm"
            onClick={handleTriage}
            disabled={saving}
          >
            {saving ? "Saving…" : "Save triage"}
          </button>
        </>
      )}

      {mode === "note" && (
        <>
          <FormField label="Note" required>
            <FormTextarea value={noteText} onChange={setNoteText} placeholder="Enter an investigation note…" rows={4} />
          </FormField>
          <button
            className="portal-button portal-button--primary portal-button--sm"
            onClick={handleNote}
            disabled={saving}
          >
            {saving ? "Saving…" : "Add note"}
          </button>
        </>
      )}

      {mode === "escalate" && (
        <>
          <FormField label="External case ID" required hint="JIRA, ServiceNow, or other external reference">
            <FormInput value={caseId} onChange={setCaseId} placeholder="e.g. TH-1234 or JIRA-5678" />
          </FormField>
          <FormField label="Escalation note">
            <FormTextarea value={escNote} onChange={setEscNote} placeholder="Optional notes for the escalation…" rows={3} />
          </FormField>
          <button
            className="portal-button portal-button--primary portal-button--sm"
            onClick={handleEscalate}
            disabled={saving}
          >
            {saving ? "Escalating…" : "Escalate alert"}
          </button>
        </>
      )}

      {mode === "close" && (
        <>
          <div style={{ fontSize: ".9rem", color: "var(--text-2)", marginBottom: ".75rem" }}>
            Closing marks this alert as final and ends the triage workflow.
          </div>
          <FormField label="Closing reason">
            <FormInput value={closeReason} onChange={setCloseReason} placeholder="Optional reason for closing" />
          </FormField>
          <button
            className="portal-button portal-button--primary portal-button--sm"
            onClick={handleClose}
            disabled={saving}
          >
            {saving ? "Closing…" : "Close alert"}
          </button>
        </>
      )}
    </Panel>
  );
}
