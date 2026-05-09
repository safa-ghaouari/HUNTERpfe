import React, { useCallback, useEffect, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  ConfirmDialog, DetailRow, ErrorState, LoadingState,
  Panel, PortalPageHeader, useToast,
} from "../../../components/PortalShell";
import ReportStatusBadge from "../../../components/reports/ReportStatusBadge";
import ReportReviewStatusBadge from "../../../components/reports/ReportReviewStatusBadge";
import ReportVisibilityBadge from "../../../components/reports/ReportVisibilityBadge";
import ReportSectionsPanel from "../../../components/reports/ReportSectionsPanel";
import ReportReviewPanel from "../../../components/reports/ReportReviewPanel";
import ReportPublishPanel from "../../../components/reports/ReportPublishPanel";
import ReportDownloadButton from "../../../components/reports/ReportDownloadButton";
import { reports } from "../../../services/reportsApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }
function tc(v) {
  return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

const TABS = ["overview", "sections", "review", "publish", "download", "metadata"];

function OverviewTab({ report, navigate, onGenerate, generating }) {
  const isPdfReady = report.status === "ready" || report.status === "generated";

  return (
    <Panel title="Report overview">
      <div className="detail-section">
        <DetailRow label="Title"         value={report.title || report.name || "Untitled"} />
        <DetailRow label="Status"        value={<ReportStatusBadge status={report.status} />} />
        <DetailRow label="Review status" value={<ReportReviewStatusBadge status={report.review_status} />} />
        <DetailRow label="Visibility"    value={<ReportVisibilityBadge publishedToClient={report.published_to_client} archived={report.archived} />} />
        {report.client_id && (
          <DetailRow
            label="Client"
            value={
              <button
                className="portal-button portal-button--secondary portal-button--sm"
                onClick={() => navigate(`/admin/clients/${report.client_id}`)}
              >
                {report.client_id.slice(0, 8)}… →
              </button>
            }
          />
        )}
        {report.hunt_id && (
          <DetailRow
            label="Hunt"
            value={
              <button
                className="portal-button portal-button--secondary portal-button--sm"
                onClick={() => navigate(`/admin/hunts/${report.hunt_id}`)}
              >
                {report.hunt_id.slice(0, 8)}… →
              </button>
            }
          />
        )}
        <DetailRow label="Created"   value={fdt(report.created_at)} />
        {report.generated_at  && <DetailRow label="Generated"  value={fdt(report.generated_at)} />}
        {report.reviewed_at   && <DetailRow label="Reviewed"   value={fdt(report.reviewed_at)} />}
        {report.published_at  && <DetailRow label="Published"  value={fdt(report.published_at)} />}
        {report.archived_at   && <DetailRow label="Archived"   value={fdt(report.archived_at)} />}
      </div>

      <div style={{ marginTop: "1rem", display: "flex", gap: ".5rem", flexWrap: "wrap" }}>
        <button
          className="portal-button portal-button--secondary portal-button--sm"
          onClick={onGenerate}
          disabled={generating}
        >
          {generating ? "Generating…" : isPdfReady ? "Regenerate PDF" : "Generate PDF"}
        </button>
        {isPdfReady && (
          <ReportDownloadButton reportId={report.id} filename={`report-${report.id}.pdf`} />
        )}
      </div>
    </Panel>
  );
}

function MetadataTab({ report }) {
  const fields = [
    ["id",              "Report ID"],
    ["report_type",     "Report type"],
    ["format",          "Format"],
    ["file_path",       "File path"],
    ["file_size_bytes", "File size"],
    ["version",         "Version"],
    ["language",        "Language"],
    ["created_at",      "Created at"],
    ["updated_at",      "Updated at"],
    ["generated_at",    "Generated at"],
    ["reviewed_at",     "Reviewed at"],
    ["reviewed_by",     "Reviewed by"],
    ["published_at",    "Published at"],
    ["published_by",    "Published by"],
    ["archived_at",     "Archived at"],
  ];

  return (
    <Panel title="Metadata">
      <div className="detail-section">
        {fields.map(([key, label]) => {
          const value = report[key];
          if (value == null || value === "") return null;
          // Never show MinIO object keys or internal storage paths
          if (key === "file_path") return null;
          const display = typeof value === "number"
            ? key === "file_size_bytes" ? `${(value / 1024).toFixed(1)} KB` : String(value)
            : fdt(value) !== "—" && key.endsWith("_at") ? fdt(value) : String(value);
          return <DetailRow key={key} label={label} value={display} />;
        })}
      </div>
    </Panel>
  );
}

export default function ReportDetailPage() {
  const { reportId } = useParams();
  const navigate     = useNavigate();
  const toast        = useToast();
  const [searchParams, setSearchParams] = useSearchParams();

  const [report, setReport]   = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [generating, setGenerating] = useState(false);
  const [confirmRegen, setConfirmRegen] = useState(false);

  const tabParam  = searchParams.get("tab");
  const [activeTab, setActiveTab] = useState(TABS.includes(tabParam) ? tabParam : "overview");

  function selectTab(tab) {
    setActiveTab(tab);
    setSearchParams(tab !== "overview" ? { tab } : {}, { replace: true });
  }

  const load = useCallback(() => {
    setLoading(true);
    reports.get(reportId)
      .then((r) => { setReport(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Report not found."))
      .finally(() => setLoading(false));
  }, [reportId]);

  useEffect(() => { load(); }, [load]);

  async function doGenerate() {
    setConfirmRegen(false);
    setGenerating(true);
    try {
      await reports.generate(reportId);
      toast("PDF generation started.", "success");
      load();
    } catch (err) {
      toast(err.response?.data?.detail || "Generation failed.", "error");
    } finally {
      setGenerating(false);
    }
  }

  function handleGenerate() {
    const isPdfReady = report?.status === "ready" || report?.status === "generated";
    if (isPdfReady) { setConfirmRegen(true); return; }
    doGenerate();
  }

  if (loading) return <AdminLayout><div className="portal-page-grid"><LoadingState /></div></AdminLayout>;
  if (error || !report) return (
    <AdminLayout>
      <div className="portal-page-grid">
        <ErrorState label="Could not load report." detail={error} onRetry={() => navigate(0)} />
      </div>
    </AdminLayout>
  );

  const isPdfReady = report.status === "ready" || report.status === "generated";

  return (
    <AdminLayout>
      {confirmRegen && (
        <ConfirmDialog
          title="Regenerate PDF?"
          message="This report already has a PDF. Regenerating will replace it. Continue?"
          onConfirm={doGenerate}
          onCancel={() => setConfirmRegen(false)}
        />
      )}

      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Reports"
          title={report.title || report.name || "Report"}
          subtitle={
            <span style={{ display: "flex", gap: ".5rem", alignItems: "center", flexWrap: "wrap" }}>
              <ReportStatusBadge status={report.status} />
              <ReportReviewStatusBadge status={report.review_status} />
              <ReportVisibilityBadge publishedToClient={report.published_to_client} archived={report.archived} />
            </span>
          }
          actions={
            <button className="portal-button portal-button--secondary" onClick={() => navigate("/admin/reports")}>
              ← All reports
            </button>
          }
        />

        <div style={{ display: "flex", gap: ".4rem", flexWrap: "wrap" }}>
          {TABS.map((tab) => (
            <button
              key={tab}
              className={`portal-button ${activeTab === tab ? "portal-button--primary" : "portal-button--secondary"}`}
              onClick={() => selectTab(tab)}
            >
              {tc(tab)}
            </button>
          ))}
        </div>

        {activeTab === "overview"  && (
          <OverviewTab
            report={report}
            navigate={navigate}
            onGenerate={handleGenerate}
            generating={generating}
          />
        )}
        {activeTab === "sections"  && <ReportSectionsPanel sections={report.sections || report.structured_sections} />}
        {activeTab === "review"    && <ReportReviewPanel report={report} onUpdated={(r) => setReport(r)} />}
        {activeTab === "publish"   && <ReportPublishPanel report={report} onUpdated={(r) => setReport(r)} />}
        {activeTab === "download"  && (
          <Panel title="Download">
            {isPdfReady ? (
              <div style={{ display: "flex", flexDirection: "column", gap: ".75rem" }}>
                <div style={{ fontSize: ".9rem" }}>PDF is ready for download.</div>
                <ReportDownloadButton
                  reportId={reportId}
                  filename={`report-${reportId}.pdf`}
                  label="Download report PDF"
                />
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: ".75rem" }}>
                <div style={{ color: "var(--text-2)", fontSize: ".9rem" }}>
                  PDF is not ready. Current status: <strong>{report.status || "unknown"}</strong>.
                </div>
                <button
                  className="portal-button portal-button--secondary portal-button--sm"
                  onClick={handleGenerate}
                  disabled={generating}
                >
                  {generating ? "Generating…" : "Generate PDF"}
                </button>
              </div>
            )}
          </Panel>
        )}
        {activeTab === "metadata"  && <MetadataTab report={report} />}
      </div>
    </AdminLayout>
  );
}
