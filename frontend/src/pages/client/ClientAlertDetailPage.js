import React, { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import ClientLayout from "../../components/layouts/ClientLayout";
import {
  DetailRow, ErrorState, LoadingState,
  Panel, PortalPageHeader,
} from "../../components/PortalShell";
import AlertSeverityBadge from "../../components/alerts/AlertSeverityBadge";
import AlertStatusBadge from "../../components/alerts/AlertStatusBadge";
import { alerts } from "../../services/alertsApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

export default function ClientAlertDetailPage() {
  const { alertId } = useParams();
  const navigate = useNavigate();

  const [alert, setAlert]     = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");

  useEffect(() => {
    alerts.clientGet(alertId)
      .then((r) => { setAlert(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Alert not found."))
      .finally(() => setLoading(false));
  }, [alertId]);

  if (loading) return <ClientLayout><div className="portal-page-grid"><LoadingState /></div></ClientLayout>;
  if (error || !alert) return (
    <ClientLayout>
      <div className="portal-page-grid">
        <ErrorState label="Could not load alert." detail={error} onRetry={() => navigate(0)} />
      </div>
    </ClientLayout>
  );

  return (
    <ClientLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="My Alerts"
          title={alert.title || "Alert"}
          subtitle={
            <span style={{ display: "flex", gap: ".5rem", alignItems: "center", flexWrap: "wrap" }}>
              <AlertSeverityBadge severity={alert.severity} />
              <AlertStatusBadge status={alert.status} />
            </span>
          }
          actions={
            <button className="portal-button portal-button--secondary" onClick={() => navigate("/client/alerts")}>
              ← All alerts
            </button>
          }
        />

        <Panel title="Alert details">
          <div className="detail-section">
            <DetailRow label="Title"    value={alert.title || "—"} />
            <DetailRow label="Severity" value={<AlertSeverityBadge severity={alert.severity} />} />
            <DetailRow label="Status"   value={<AlertStatusBadge status={alert.status} />} />
            <DetailRow label="Detected" value={fdt(alert.created_at)} />
            <DetailRow label="Updated"  value={fdt(alert.updated_at)} />
            {alert.recommended_action && (
              <DetailRow label="Recommended action" value={alert.recommended_action} />
            )}
          </div>
        </Panel>

        {alert.description && (
          <Panel title="Description">
            <p style={{ margin: 0, fontSize: ".9rem", lineHeight: 1.6 }}>{alert.description}</p>
          </Panel>
        )}

        {alert.iocs?.length > 0 && (
          <Panel title={`Indicators of compromise (${alert.iocs.length})`}>
            <div style={{ display: "flex", flexWrap: "wrap", gap: ".35rem" }}>
              {alert.iocs.map((ioc, i) => (
                <code key={i} style={{ fontSize: ".82rem", padding: ".2rem .5rem", background: "var(--surface-2)", borderRadius: ".3rem" }}>
                  {ioc}
                </code>
              ))}
            </div>
          </Panel>
        )}
      </div>
    </ClientLayout>
  );
}
