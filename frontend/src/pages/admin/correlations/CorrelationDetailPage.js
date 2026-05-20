import React, { useCallback, useEffect, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DetailRow, EmptyState, ErrorState, LoadingState,
  Panel, PortalPageHeader,
} from "../../../components/PortalShell";
import CorrelationSeverityBadge from "../../../components/correlations/CorrelationSeverityBadge";
import RiskScoreBadge from "../../../components/correlations/RiskScoreBadge";
import EvidencePanel from "../../../components/correlations/EvidencePanel";
import MitreMappingsPanel from "../../../components/mitre/MitreMappingsPanel";
import EnrichmentRunPanel from "../../../components/enrichment/EnrichmentRunPanel";
import { correlations } from "../../../api/correlationApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }
function tc(v) {
  return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

const TABS = ["overview", "evidence", "recommendation", "mitre", "enrichment"];

function OverviewTab({ finding, navigate }) {
  return (
    <Panel title="Correlation details">
      <div className="detail-section">
        <DetailRow label="Client"          value={finding.client_name || "—"} />
        <DetailRow label="Matched value"   value={<code style={{ fontSize: ".88rem" }}>{finding.matched_value}</code>} />
        <DetailRow label="Match type"      value={tc(finding.match_type)} />
        <DetailRow label="Severity"        value={<CorrelationSeverityBadge severity={finding.severity} />} />
        <DetailRow label="Risk score"      value={<RiskScoreBadge score={finding.risk_score} />} />
        <DetailRow label="Confidence"      value={finding.confidence != null ? `${finding.confidence}%` : "—"} />
        <DetailRow label="Frequency"       value={String(finding.frequency ?? "—")} />
        <DetailRow label="External source" value={finding.source_external || "—"} />
        <DetailRow label="Internal source" value={finding.source_internal || "—"} />
        <DetailRow label="First seen"      value={fdt(finding.first_seen)} />
        <DetailRow label="Last seen"       value={fdt(finding.last_seen)} />
        {finding.asset_id && (
          <DetailRow label="Asset ID" value={<code style={{ fontSize: ".82rem" }}>{finding.asset_id}</code>} />
        )}
        {finding.hunt_id && (
          <DetailRow
            label="Hunt"
            value={
              <button
                className="portal-button portal-button--secondary portal-button--sm"
                onClick={() => navigate(`/admin/hunts/${finding.hunt_id}`)}
              >
                {finding.hunt_id.slice(0, 8)}… →
              </button>
            }
          />
        )}
        {finding.fingerprint && (
          <DetailRow label="Fingerprint" value={<code style={{ fontSize: ".78rem" }}>{finding.fingerprint}</code>} />
        )}
        <DetailRow label="Created" value={fdt(finding.created_at)} />
      </div>
    </Panel>
  );
}

function EvidenceTab({ finding }) {
  return (
    <Panel title="Evidence">
      {finding.score_breakdown && Object.keys(finding.score_breakdown).length > 0 && (
        <div style={{ marginBottom: "1rem" }}>
          <div style={{ fontSize: ".78rem", fontWeight: 700, textTransform: "uppercase", color: "var(--text-2)", marginBottom: ".4rem" }}>
            Score breakdown
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(140px, 1fr))", gap: ".4rem" }}>
            {Object.entries(finding.score_breakdown).map(([k, v]) => (
              <div key={k} style={{ padding: ".4rem .6rem", background: "var(--surface-2)", borderRadius: ".4rem", fontSize: ".87rem" }}>
                <div style={{ color: "var(--text-2)", fontSize: ".78rem" }}>{k}</div>
                <div style={{ fontWeight: 600 }}>{String(v)}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {finding.event_ids?.length > 0 && (
        <div style={{ marginBottom: "1rem" }}>
          <div style={{ fontSize: ".78rem", fontWeight: 700, textTransform: "uppercase", color: "var(--text-2)", marginBottom: ".4rem" }}>
            Matched events ({finding.event_ids.length})
          </div>
          <div style={{ color: "var(--text-2)", fontSize: ".9rem" }}>
            {finding.event_ids.length} normalized event{finding.event_ids.length !== 1 ? "s" : ""} matched this finding.
          </div>
        </div>
      )}

      <div>
        <div style={{ fontSize: ".78rem", fontWeight: 700, textTransform: "uppercase", color: "var(--text-2)", marginBottom: ".5rem" }}>
          Evidence data
        </div>
        <EvidencePanel evidence={finding.evidence} title="Evidence" />
      </div>
    </Panel>
  );
}

function RecommendationTab({ finding }) {
  if (!finding.explanation && !finding.recommendation) {
    return (
      <Panel title="Recommendation">
        <EmptyState label="No recommendation available." detail="The correlation engine did not produce a recommendation for this finding." />
      </Panel>
    );
  }

  return (
    <Panel title="Recommendation">
      {finding.explanation && (
        <div style={{ marginBottom: "1rem" }}>
          <div style={{ fontSize: ".78rem", fontWeight: 700, textTransform: "uppercase", color: "var(--text-2)", marginBottom: ".4rem" }}>
            Explanation
          </div>
          <p style={{ margin: 0, fontSize: ".9rem", lineHeight: 1.6 }}>{finding.explanation}</p>
        </div>
      )}
      {finding.recommendation && (
        <div>
          <div style={{ fontSize: ".78rem", fontWeight: 700, textTransform: "uppercase", color: "var(--text-2)", marginBottom: ".4rem" }}>
            Recommended action
          </div>
          <p style={{ margin: 0, fontSize: ".9rem", lineHeight: 1.6 }}>{finding.recommendation}</p>
        </div>
      )}
    </Panel>
  );
}

export default function CorrelationDetailPage() {
  const { correlationId } = useParams();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const [finding, setFinding] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");

  const tabParam = searchParams.get("tab");
  const [activeTab, setActiveTab] = useState(TABS.includes(tabParam) ? tabParam : "overview");

  function selectTab(tab) {
    setActiveTab(tab);
    setSearchParams(tab !== "overview" ? { tab } : {}, { replace: true });
  }

  useEffect(() => {
    setLoading(true);
    correlations.get(correlationId)
      .then((r) => { setFinding(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Correlation not found."))
      .finally(() => setLoading(false));
  }, [correlationId]);

  if (loading) return <AdminLayout><div className="portal-page-grid"><LoadingState /></div></AdminLayout>;
  if (error || !finding) return (
    <AdminLayout>
      <div className="portal-page-grid">
        <ErrorState label="Could not load correlation." detail={error} onRetry={() => navigate(0)} />
      </div>
    </AdminLayout>
  );

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Correlations"
          title={finding.matched_value || "Correlation finding"}
          subtitle={
            <span style={{ display: "flex", gap: ".5rem", alignItems: "center", flexWrap: "wrap" }}>
              <CorrelationSeverityBadge severity={finding.severity} />
              <RiskScoreBadge score={finding.risk_score} />
              <span style={{ color: "var(--text-2)", fontSize: ".9rem" }}>{tc(finding.match_type)}</span>
            </span>
          }
          actions={
            <button className="portal-button portal-button--secondary" onClick={() => navigate("/admin/correlations")}>
              ← All correlations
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

        {activeTab === "overview"        && <OverviewTab finding={finding} navigate={navigate} />}
        {activeTab === "evidence"        && <EvidenceTab finding={finding} />}
        {activeTab === "recommendation"  && <RecommendationTab finding={finding} />}
        {activeTab === "mitre"           && <MitreMappingsPanel entityType="correlation" entityId={correlationId} />}
        {activeTab === "enrichment"      && <EnrichmentRunPanel entityType="correlation" entityId={correlationId} />}
      </div>
    </AdminLayout>
  );
}
