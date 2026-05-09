import React, { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import ClientLayout from "../../components/layouts/ClientLayout";
import {
  DetailRow, ErrorState, LoadingState, Panel, PortalPageHeader,
} from "../../components/PortalShell";
import CorrelationSeverityBadge from "../../components/correlations/CorrelationSeverityBadge";
import RiskScoreBadge from "../../components/correlations/RiskScoreBadge";
import { clientCorrelations } from "../../services/correlationApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

export default function ClientCorrelationDetailPage() {
  const { correlationId } = useParams();
  const navigate          = useNavigate();

  const [finding, setFinding] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");

  useEffect(() => {
    clientCorrelations.get(correlationId)
      .then((r) => { setFinding(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Correlation not found."))
      .finally(() => setLoading(false));
  }, [correlationId]);

  if (loading) return <ClientLayout><div className="portal-page-grid"><LoadingState /></div></ClientLayout>;
  if (error || !finding) return (
    <ClientLayout>
      <div className="portal-page-grid">
        <ErrorState label="Could not load correlation." detail={error} onRetry={() => navigate(0)} />
      </div>
    </ClientLayout>
  );

  return (
    <ClientLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Threat Correlations"
          title={finding.matched_value || "Correlation finding"}
          subtitle={
            <span style={{ display: "flex", gap: ".5rem", alignItems: "center", flexWrap: "wrap" }}>
              <CorrelationSeverityBadge severity={finding.severity} />
              <RiskScoreBadge score={finding.risk_score} />
            </span>
          }
          actions={
            <button className="portal-button portal-button--secondary" onClick={() => navigate("/client/correlations")}>
              ← All correlations
            </button>
          }
        />

        <Panel title="Finding details">
          <div className="detail-section">
            <DetailRow label="Observable"   value={<code style={{ fontSize: ".88rem" }}>{finding.matched_value || "—"}</code>} />
            <DetailRow label="Match type"   value={finding.match_type || "—"} />
            <DetailRow label="Severity"     value={<CorrelationSeverityBadge severity={finding.severity} />} />
            <DetailRow label="Risk score"   value={<RiskScoreBadge score={finding.risk_score} />} />
            {finding.confidence != null && (
              <DetailRow label="Confidence"   value={`${finding.confidence}%`} />
            )}
            <DetailRow label="First seen"   value={fdt(finding.first_seen)} />
            <DetailRow label="Last seen"    value={fdt(finding.last_seen)} />
          </div>
        </Panel>

        {finding.recommendation && (
          <Panel title="Recommendation">
            <p style={{ margin: 0, fontSize: ".9rem", lineHeight: 1.6 }}>{finding.recommendation}</p>
          </Panel>
        )}

        {finding.explanation && (
          <Panel title="Explanation">
            <p style={{ margin: 0, fontSize: ".9rem", lineHeight: 1.6 }}>{finding.explanation}</p>
          </Panel>
        )}
      </div>
    </ClientLayout>
  );
}
