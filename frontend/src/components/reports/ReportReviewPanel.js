import React, { useState } from "react";
import {
  FormField, FormSelect, FormTextarea, Panel, useToast,
} from "../PortalShell";
import ReportReviewStatusBadge from "./ReportReviewStatusBadge";
import { reports } from "../../api/reportsApi";

const REVIEW_STATUS_OPTS = [
  { value: "",                    label: "— Keep current —" },
  { value: "reviewed_by_soc",     label: "Reviewed" },
  { value: "published_to_client", label: "Mark as published" },
  { value: "archived",            label: "Archive" },
];

export default function ReportReviewPanel({ report, onUpdated }) {
  const toast = useToast();
  const [reviewStatus, setReviewStatus] = useState("");
  const [reviewNotes,  setReviewNotes]  = useState("");
  const [saving,       setSaving]       = useState(false);
  const [error,        setError]        = useState("");

  async function handleReview() {
    const payload = {};
    if (reviewStatus)       payload.review_status = reviewStatus;
    if (reviewNotes.trim()) payload.review_notes  = reviewNotes.trim();

    if (Object.keys(payload).length === 0) {
      setError("No changes selected.");
      return;
    }

    setSaving(true);
    setError("");
    try {
      const r = await reports.review(report.id, payload);
      toast("Review saved.", "success");
      setReviewStatus(""); setReviewNotes("");
      onUpdated(r.data);
    } catch (err) {
      const detail = err.response?.data?.detail;
      setError(Array.isArray(detail) ? detail.map((d) => d.msg).join("; ") : detail || "Review failed.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <Panel title="SOC review">
      <div style={{ marginBottom: "1rem" }}>
        <div style={{ fontSize: ".78rem", color: "var(--text-2)", marginBottom: ".3rem" }}>Current review status</div>
        <ReportReviewStatusBadge status={report.review_status} />
        {report.reviewed_at && (
          <div style={{ fontSize: ".82rem", color: "var(--text-2)", marginTop: ".25rem" }}>
            Reviewed {new Date(report.reviewed_at).toLocaleString()}
            {report.reviewed_by && ` by ${report.reviewed_by}`}
          </div>
        )}
        {report.review_notes && (
          <div style={{ marginTop: ".5rem", padding: ".6rem .85rem", background: "var(--surface-2)", borderRadius: ".4rem", fontSize: ".9rem" }}>
            {report.review_notes}
          </div>
        )}
      </div>

      {error && <div className="login-error" style={{ marginBottom: ".75rem" }}>{error}</div>}

      <FormField label="Update review status">
        <FormSelect value={reviewStatus} onChange={setReviewStatus} options={REVIEW_STATUS_OPTS} />
      </FormField>
      <FormField label="Review notes" hint="Internal only — not shown to client">
        <FormTextarea value={reviewNotes} onChange={setReviewNotes} rows={4} placeholder="SOC review notes…" />
      </FormField>

      <div style={{ display: "flex", gap: ".5rem" }}>
        <button
          className="portal-button portal-button--primary portal-button--sm"
          onClick={handleReview}
          disabled={saving}
        >
          {saving ? "Saving…" : "Save review"}
        </button>
      </div>

      <div style={{ marginTop: ".75rem", fontSize: ".8rem", color: "var(--text-2)" }}>
        Saving the review does not publish the report. Use the Publish tab to publish.
      </div>
    </Panel>
  );
}
