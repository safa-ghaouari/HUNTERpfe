import React, { useCallback, useEffect, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DetailRow, EmptyState, ErrorState, LoadingState,
  Panel, PortalPageHeader,
} from "../../../components/PortalShell";
import AlertSeverityBadge from "../../../components/alerts/AlertSeverityBadge";
import AlertStatusBadge from "../../../components/alerts/AlertStatusBadge";
import AlertVerdictBadge from "../../../components/alerts/AlertVerdictBadge";
import AlertEvidencePanel from "../../../components/alerts/AlertEvidencePanel";
import AlertTriagePanel from "../../../components/alerts/AlertTriagePanel";
import AlertFeedbackPanel from "../../../components/alerts/AlertFeedbackPanel";
import VerdictSuggestionCard from "../../../components/alerts/VerdictSuggestionCard";
import MitreMappingsPanel from "../../../components/mitre/MitreMappingsPanel";
import EnrichmentRunPanel from "../../../components/enrichment/EnrichmentRunPanel";
import { alerts } from "../../../services/alertsApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }
function tc(v) {
  return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

const TABS = ["overview", "evidence", "triage", "suggestion", "feedback", "mitre", "enrichment"];

function OverviewTab({ alert, navigate }) {
  return (
    <Panel title="Alert details">
      <div className="detail-section">
        <DetailRow label="Title"      value={alert.title || "—"} />
        <DetailRow label="Alert type" value={tc(alert.alert_type)} />
        <DetailRow label="Severity"   value={<AlertSeverityBadge severity={alert.severity} />} />
        <DetailRow label="Status"     value={<AlertStatusBadge status={alert.status} />} />
        {alert.verdict && (
          <DetailRow label="Verdict"  value={<AlertVerdictBadge verdict={alert.verdict} />} />
        )}
        {alert.confidence_score != null && (
          <DetailRow label="Confidence" value={`${alert.confidence_score}%`} />
        )}
        {alert.risk_score != null && (
          <DetailRow label="Risk score" value={String(alert.risk_score)} />
        )}
        <DetailRow label="Source" value={alert.source || "—"} />
        {alert.client_id && (
          <DetailRow
            label="Client"
            value={
              <button
                className="portal-button portal-button--secondary portal-button--sm"
                onClick={() => navigate(`/admin/clients/${alert.client_id}`)}
              >
                {alert.client_id.slice(0, 8)}… →
              </button>
            }
          />
        )}
        {alert.hunt_id && (
          <DetailRow
            label="Hunt"
            value={
              <button
                className="portal-button portal-button--secondary portal-button--sm"
                onClick={() => navigate(`/admin/hunts/${alert.hunt_id}`)}
              >
                {alert.hunt_id.slice(0, 8)}… →
              </button>
            }
          />
        )}
        {alert.correlation_id && (
          <DetailRow
            label="Correlation"
            value={
              <button
                className="portal-button portal-button--secondary portal-button--sm"
                onClick={() => navigate(`/admin/correlations/${alert.correlation_id}`)}
              >
                {alert.correlation_id.slice(0, 8)}… →
              </button>
            }
          />
        )}
        {alert.asset_id && (
          <DetailRow label="Asset ID" value={<code style={{ fontSize: ".82rem" }}>{alert.asset_id}</code>} />
        )}
        {alert.assigned_to && (
          <DetailRow label="Assigned to" value={<code style={{ fontSize: ".82rem" }}>{alert.assigned_to}</code>} />
        )}
        {alert.escalated_to_case_id && (
          <DetailRow label="Case ID" value={<code style={{ fontSize: ".82rem" }}>{alert.escalated_to_case_id}</code>} />
        )}
        {alert.recommended_action && (
          <DetailRow label="Recommended action" value={alert.recommended_action} />
        )}
        {alert.triage_started_at && (
          <DetailRow label="Triage started" value={fdt(alert.triage_started_at)} />
        )}
        {alert.triage_closed_at && (
          <DetailRow label="Triage closed" value={fdt(alert.triage_closed_at)} />
        )}
        <DetailRow label="Created" value={fdt(alert.created_at)} />
        <DetailRow label="Updated" value={fdt(alert.updated_at)} />
      </div>

      {alert.analyst_note && (
        <div style={{ marginTop: "1rem", padding: ".75rem 1rem", background: "var(--surface-2)", borderRadius: ".4rem" }}>
          <div style={{ fontSize: ".78rem", fontWeight: 700, textTransform: "uppercase", color: "var(--text-2)", marginBottom: ".3rem" }}>
            Analyst note (internal)
          </div>
          <p style={{ margin: 0, fontSize: ".9rem", lineHeight: 1.6 }}>{alert.analyst_note}</p>
        </div>
      )}

      {alert.false_positive_reason && (
        <div style={{ marginTop: ".75rem", padding: ".75rem 1rem", background: "var(--surface-2)", borderRadius: ".4rem" }}>
          <div style={{ fontSize: ".78rem", fontWeight: 700, textTransform: "uppercase", color: "var(--text-2)", marginBottom: ".3rem" }}>
            False positive reason (internal)
          </div>
          <p style={{ margin: 0, fontSize: ".9rem", lineHeight: 1.6 }}>{alert.false_positive_reason}</p>
        </div>
      )}
    </Panel>
  );
}

function EvidenceTab({ alert }) {
  const hasRaw = alert.raw_log_ref || alert.raw_data;
  return (
    <Panel title="Evidence">
      {alert.description && (
        <div style={{ marginBottom: "1rem" }}>
          <div style={{ fontSize: ".78rem", fontWeight: 700, textTransform: "uppercase", color: "var(--text-2)", marginBottom: ".4rem" }}>
            Description
          </div>
          <p style={{ margin: 0, fontSize: ".9rem", lineHeight: 1.6 }}>{alert.description}</p>
        </div>
      )}

      {alert.iocs?.length > 0 && (
        <div style={{ marginBottom: "1rem" }}>
          <div style={{ fontSize: ".78rem", fontWeight: 700, textTransform: "uppercase", color: "var(--text-2)", marginBottom: ".4rem" }}>
            IOCs ({alert.iocs.length})
          </div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: ".35rem" }}>
            {alert.iocs.map((ioc, i) => (
              <code key={i} style={{ fontSize: ".82rem", padding: ".2rem .5rem", background: "var(--surface-2)", borderRadius: ".3rem" }}>
                {ioc}
              </code>
            ))}
          </div>
        </div>
      )}

      <AlertEvidencePanel evidence={alert.evidence_summary} />

      {hasRaw && (
        <div style={{ marginTop: "1rem" }}>
          <div style={{ fontSize: ".78rem", fontWeight: 700, textTransform: "uppercase", color: "var(--text-2)", marginBottom: ".4rem" }}>
            Raw log reference
          </div>
          <code style={{ fontSize: ".82rem" }}>{alert.raw_log_ref || "—"}</code>
        </div>
      )}
    </Panel>
  );
}

export default function AlertDetailPage() {
  const { alertId } = useParams();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const [alert, setAlert]   = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [suggestion, setSuggestion] = useState(null);

  const tabParam  = searchParams.get("tab");
  const [activeTab, setActiveTab] = useState(TABS.includes(tabParam) ? tabParam : "overview");

  function selectTab(tab) {
    setActiveTab(tab);
    setSearchParams(tab !== "overview" ? { tab } : {}, { replace: true });
  }

  const load = useCallback(() => {
    setLoading(true);
    alerts.get(alertId)
      .then((r) => { setAlert(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Alert not found."))
      .finally(() => setLoading(false));
  }, [alertId]);

  useEffect(() => { load(); }, [load]);

  if (loading) return <AdminLayout><div className="portal-page-grid"><LoadingState /></div></AdminLayout>;
  if (error || !alert) return (
    <AdminLayout>
      <div className="portal-page-grid">
        <ErrorState label="Could not load alert." detail={error} onRetry={() => navigate(0)} />
      </div>
    </AdminLayout>
  );

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Alerts"
          title={alert.title || "Alert"}
          subtitle={
            <span style={{ display: "flex", gap: ".5rem", alignItems: "center", flexWrap: "wrap" }}>
              <AlertSeverityBadge severity={alert.severity} />
              <AlertStatusBadge status={alert.status} />
              {alert.verdict && <AlertVerdictBadge verdict={alert.verdict} />}
            </span>
          }
          actions={
            <button className="portal-button portal-button--secondary" onClick={() => navigate("/admin/alerts")}>
              ← All alerts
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

        {activeTab === "overview"   && <OverviewTab alert={alert} navigate={navigate} />}
        {activeTab === "evidence"   && <EvidenceTab alert={alert} />}
        {activeTab === "triage"     && (
          <AlertTriagePanel
            alert={alert}
            onUpdated={(updated) => setAlert(updated)}
            prefillSuggestion={suggestion}
          />
        )}
        {activeTab === "suggestion" && (
          <VerdictSuggestionCard
            alertId={alertId}
            onApply={(s) => { setSuggestion(s); selectTab("triage"); }}
          />
        )}
        {activeTab === "feedback"    && <AlertFeedbackPanel alertId={alertId} />}
        {activeTab === "mitre"       && <MitreMappingsPanel entityType="alert" entityId={alertId} />}
        {activeTab === "enrichment"  && <EnrichmentRunPanel entityType="alert" entityId={alertId} />}
      </div>
    </AdminLayout>
  );
}
