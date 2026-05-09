import React, { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import ClientLayout from "../../components/layouts/ClientLayout";
import {
  ErrorState, LoadingState, Panel, PortalPageHeader,
} from "../../components/PortalShell";
import ReportDownloadButton from "../../components/reports/ReportDownloadButton";
import { reports } from "../../services/reportsApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

function SafeSummaryPanel({ report }) {
  const sections = report.sections || report.structured_sections || {};

  const summary = sections.executive_summary || report.executive_summary || report.summary;
  const recs    = sections.recommendations || report.recommendations;

  return (
    <>
      {summary && (
        <Panel title="Executive summary">
          {typeof summary === "string"
            ? <p style={{ margin: 0, fontSize: ".9rem", lineHeight: 1.7 }}>{summary}</p>
            : summary.text || summary.content
              ? <p style={{ margin: 0, fontSize: ".9rem", lineHeight: 1.7 }}>{summary.text || summary.content}</p>
              : <p style={{ margin: 0, fontSize: ".9rem", color: "var(--text-2)" }}>Summary available in the full report.</p>
          }
        </Panel>
      )}

      {recs && (
        <Panel title="Recommendations">
          {typeof recs === "string" ? (
            <p style={{ margin: 0, fontSize: ".9rem", lineHeight: 1.7 }}>{recs}</p>
          ) : Array.isArray(recs) ? (
            <ul style={{ margin: 0, paddingLeft: "1.25rem" }}>
              {recs.map((r, i) => (
                <li key={i} style={{ fontSize: ".9rem", marginBottom: ".3rem" }}>
                  {typeof r === "string" ? r : r.text || r.description || JSON.stringify(r)}
                </li>
              ))}
            </ul>
          ) : (
            <p style={{ margin: 0, fontSize: ".9rem", color: "var(--text-2)" }}>
              See full report for recommendations.
            </p>
          )}
        </Panel>
      )}
    </>
  );
}

export default function ClientReportDetailPage() {
  const { reportId } = useParams();
  const navigate     = useNavigate();

  const [report, setReport]   = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");

  useEffect(() => {
    reports.clientGet(reportId)
      .then((r) => { setReport(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Report not found."))
      .finally(() => setLoading(false));
  }, [reportId]);

  if (loading) return <ClientLayout><div className="portal-page-grid"><LoadingState /></div></ClientLayout>;
  if (error || !report) return (
    <ClientLayout>
      <div className="portal-page-grid">
        <ErrorState label="Could not load report." detail={error} onRetry={() => navigate(0)} />
      </div>
    </ClientLayout>
  );

  return (
    <ClientLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Reports"
          title={report.title || report.name || "Security Report"}
          subtitle={
            <span style={{ color: "var(--text-2)", fontSize: ".9rem" }}>
              Published {fdt(report.published_at)}
            </span>
          }
          actions={
            <div style={{ display: "flex", gap: ".5rem" }}>
              <ReportDownloadButton
                reportId={reportId}
                clientMode
                filename={`report-${reportId}.pdf`}
              />
              <button className="portal-button portal-button--secondary" onClick={() => navigate("/client/reports")}>
                ← All reports
              </button>
            </div>
          }
        />

        <Panel title="Report details">
          <div style={{ display: "flex", flexDirection: "column", gap: ".35rem" }}>
            <div style={{ display: "flex", gap: ".5rem" }}>
              <span style={{ fontSize: ".82rem", color: "var(--text-2)", minWidth: "120px" }}>Published</span>
              <span style={{ fontSize: ".9rem" }}>{fdt(report.published_at)}</span>
            </div>
            <div style={{ display: "flex", gap: ".5rem" }}>
              <span style={{ fontSize: ".82rem", color: "var(--text-2)", minWidth: "120px" }}>Created</span>
              <span style={{ fontSize: ".9rem" }}>{fdt(report.created_at)}</span>
            </div>
          </div>
        </Panel>

        <SafeSummaryPanel report={report} />

        <Panel title="Download">
          <div style={{ display: "flex", flexDirection: "column", gap: ".5rem" }}>
            <div style={{ fontSize: ".9rem", color: "var(--text-2)" }}>
              Download the full report PDF for complete details including threat analysis and technical appendix.
            </div>
            <ReportDownloadButton
              reportId={reportId}
              clientMode
              filename={`report-${reportId}.pdf`}
              label="Download full report"
            />
          </div>
        </Panel>
      </div>
    </ClientLayout>
  );
}
