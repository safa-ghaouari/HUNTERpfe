import React, { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import ClientLayout from "../../components/layouts/ClientLayout";
import {
  DataTable, EmptyState, ErrorState, LoadingState, Panel, PortalPageHeader,
  StatCard, StatusPill,
} from "../../components/PortalShell";
import AlertSeverityBadge from "../../components/alerts/AlertSeverityBadge";
import AlertStatusBadge from "../../components/alerts/AlertStatusBadge";
import { alerts } from "../../services/alertsApi";
import { reports } from "../../services/reportsApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

export default function ClientDashboardPage() {
  const navigate = useNavigate();

  const [alertData,  setAlertData]  = useState(null);
  const [reportData, setReportData] = useState(null);
  const [loading,    setLoading]    = useState(true);
  const [errors,     setErrors]     = useState({});

  const load = useCallback(() => {
    setLoading(true);
    setErrors({});

    const safe = (promise, key) =>
      promise.then((r) => r.data).catch((e) => {
        setErrors((prev) => ({ ...prev, [key]: e.message || "Unavailable" }));
        return null;
      });

    Promise.all([
      safe(alerts.clientList({ status: "open" }), "alerts"),
      safe(reports.clientList(), "reports"),
    ]).then(([a, r]) => {
      setAlertData(a);
      setReportData(r);
    }).finally(() => setLoading(false));
  }, []);

  useEffect(() => { load(); }, [load]);

  const openAlerts    = alertData  ? alertData.length : null;
  const criticalAlerts = alertData ? alertData.filter((a) => a.severity === "critical").length : null;
  const latestReport  = reportData ? reportData[0] : null;

  const recommendations = alertData
    ? alertData.flatMap((a) => a.recommended_action ? [{ alert: a.title, action: a.recommended_action }] : []).slice(0, 5)
    : [];

  return (
    <ClientLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Client Portal"
          title="Security Overview"
          subtitle="Your current security posture"
          actions={
            <button className="portal-button portal-button--secondary" onClick={load} disabled={loading}>
              {loading ? "Refreshing…" : "Refresh"}
            </button>
          }
        />

        {/* Stats */}
        <div className="stats-grid">
          <StatCard
            label="Open Alerts"
            value={loading ? "…" : (openAlerts ?? "—")}
            tone={criticalAlerts > 0 ? "red" : "teal"}
            detail={errors.alerts ? "Unavailable" : (criticalAlerts != null ? `${criticalAlerts} critical` : "")}
          />
          <StatCard
            label="Published Reports"
            value={loading ? "…" : (reportData ? reportData.length : "—")}
            tone="teal"
            detail={errors.reports ? "Unavailable" : (latestReport ? `Latest: ${fdt(latestReport.published_at).slice(0, 10)}` : "No reports")}
          />
          <StatCard
            label="Recommendations"
            value={loading ? "…" : recommendations.length}
            tone="amber"
            detail="From open alerts"
          />
        </div>

        {/* Open alerts */}
        <Panel
          title="Open Alerts"
          subtitle="Current security alerts requiring attention"
          actions={
            <button className="portal-button portal-button--secondary" onClick={() => navigate("/client/alerts")}>
              View all
            </button>
          }
        >
          {loading ? <LoadingState /> :
           errors.alerts ? <ErrorState label="Could not load alerts." detail={errors.alerts} onRetry={load} /> :
           !alertData?.length ? <EmptyState label="No open alerts." detail="You have no active security alerts." /> : (
             <DataTable
               rowKey="id"
               rows={alertData.slice(0, 5)}
               columns={[
                 { key: "title",    label: "Alert",    render: (v) => v || "—" },
                 { key: "severity", label: "Severity", render: (v) => <AlertSeverityBadge severity={v} /> },
                 { key: "status",   label: "Status",   render: (v) => <AlertStatusBadge status={v} /> },
                 { key: "created_at", label: "Detected", render: fdt },
               ]}
               onRowClick={(row) => navigate(`/client/alerts/${row.id}`)}
             />
           )}
        </Panel>

        {/* Recommendations */}
        {recommendations.length > 0 && (
          <Panel title="Recommended actions" subtitle="From open alerts">
            <div style={{ display: "flex", flexDirection: "column", gap: ".5rem" }}>
              {recommendations.map((r, i) => (
                <div key={i} style={{ padding: ".6rem .85rem", background: "var(--surface-2)", borderRadius: ".4rem" }}>
                  <div style={{ fontSize: ".78rem", color: "var(--text-2)", marginBottom: ".15rem" }}>{r.alert}</div>
                  <div style={{ fontSize: ".9rem" }}>{r.action}</div>
                </div>
              ))}
            </div>
          </Panel>
        )}

        {/* Latest report */}
        <Panel
          title="Latest Report"
          subtitle="Most recently published security report"
          actions={
            <button className="portal-button portal-button--secondary" onClick={() => navigate("/client/reports")}>
              All reports
            </button>
          }
        >
          {loading ? <LoadingState /> :
           errors.reports ? <ErrorState label="Could not load reports." detail={errors.reports} onRetry={load} /> :
           !latestReport ? <EmptyState label="No published reports." detail="Published reports will appear here." /> : (
             <div style={{ display: "flex", flexDirection: "column", gap: ".4rem" }}>
               <div style={{ fontWeight: 600, fontSize: ".95rem" }}>
                 {latestReport.title || latestReport.name || "Security Report"}
               </div>
               <div style={{ fontSize: ".82rem", color: "var(--text-2)" }}>
                 Published {fdt(latestReport.published_at)}
               </div>
               <button
                 className="portal-button portal-button--secondary portal-button--sm"
                 style={{ alignSelf: "flex-start", marginTop: ".25rem" }}
                 onClick={() => navigate(`/client/reports/${latestReport.id}`)}
               >
                 View report →
               </button>
             </div>
           )}
        </Panel>
      </div>
    </ClientLayout>
  );
}
