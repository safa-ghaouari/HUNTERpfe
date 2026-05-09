import React, { useState } from "react";
import { ConfirmDialog, Panel, StatusPill, useToast } from "../PortalShell";
import ReportVisibilityBadge from "./ReportVisibilityBadge";
import { reports } from "../../services/reportsApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

export default function ReportPublishPanel({ report, onUpdated }) {
  const toast = useToast();
  const [showPublishConfirm,  setShowPublishConfirm]  = useState(false);
  const [showArchiveConfirm,  setShowArchiveConfirm]  = useState(false);
  const [publishing, setPublishing] = useState(false);
  const [archiving,  setArchiving]  = useState(false);

  const isPdfReady  = report.status === "ready" || report.status === "generated";
  const isPublished = report.published_to_client;
  const isArchived  = report.archived;

  async function handlePublish() {
    setShowPublishConfirm(false);
    setPublishing(true);
    try {
      const r = await reports.publish(report.id, {});
      toast("Report published to client.", "success");
      onUpdated(r.data);
    } catch (err) {
      toast(err.response?.data?.detail || "Publish failed.", "error");
    } finally {
      setPublishing(false);
    }
  }

  async function handleArchive() {
    setShowArchiveConfirm(false);
    setArchiving(true);
    try {
      const r = await reports.archive(report.id);
      toast("Report archived.", "success");
      onUpdated(r.data);
    } catch (err) {
      toast(err.response?.data?.detail || "Archive failed.", "error");
    } finally {
      setArchiving(false);
    }
  }

  return (
    <>
      {showPublishConfirm && (
        <ConfirmDialog
          title="Publish report to client"
          message="Publishing makes this report visible to the client. This cannot be undone without archiving. Proceed?"
          onConfirm={handlePublish}
          onCancel={() => setShowPublishConfirm(false)}
        />
      )}
      {showArchiveConfirm && (
        <ConfirmDialog
          title="Archive report"
          message="Archiving hides this report from the client and marks it as no longer active. Proceed?"
          onConfirm={handleArchive}
          onCancel={() => setShowArchiveConfirm(false)}
          danger
        />
      )}

      <Panel title="Visibility & publishing">
        <div style={{ marginBottom: "1.25rem" }}>
          <div style={{ fontSize: ".78rem", color: "var(--text-2)", marginBottom: ".3rem" }}>Current visibility</div>
          <ReportVisibilityBadge publishedToClient={isPublished} archived={isArchived} />
          {isPublished && report.published_at && (
            <div style={{ fontSize: ".82rem", color: "var(--text-2)", marginTop: ".25rem" }}>
              Published {fdt(report.published_at)}
              {report.published_by && ` by ${report.published_by}`}
            </div>
          )}
        </div>

        {!isPdfReady && !isPublished && (
          <div style={{
            padding: ".75rem 1rem", background: "var(--surface-2)", borderRadius: ".4rem",
            marginBottom: "1rem", fontSize: ".9rem", color: "var(--text-2)",
          }}>
            PDF is not ready. Generate the report first before publishing.
          </div>
        )}

        <div style={{ display: "flex", gap: ".5rem", flexWrap: "wrap" }}>
          {!isPublished && !isArchived && (
            <button
              className="portal-button portal-button--primary portal-button--sm"
              onClick={() => setShowPublishConfirm(true)}
              disabled={publishing || !isPdfReady}
            >
              {publishing ? "Publishing…" : "Publish to client"}
            </button>
          )}

          {isPublished && (
            <StatusPill tone="success">Published to client</StatusPill>
          )}

          {!isArchived && (
            <button
              className="portal-button portal-button--secondary portal-button--sm"
              onClick={() => setShowArchiveConfirm(true)}
              disabled={archiving}
            >
              {archiving ? "Archiving…" : "Archive report"}
            </button>
          )}

          {isArchived && (
            <StatusPill tone="neutral">Archived</StatusPill>
          )}
        </div>

        {!isPublished && isPdfReady && (
          <div style={{ marginTop: ".75rem", fontSize: ".8rem", color: "var(--text-2)" }}>
            Publishing will immediately make this report visible to the client. Complete your SOC review first.
          </div>
        )}
      </Panel>
    </>
  );
}
