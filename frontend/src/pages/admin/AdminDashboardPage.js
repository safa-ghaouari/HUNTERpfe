import React, { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import AdminLayout from "../../components/layouts/AdminLayout";
import {
  DataTable, EmptyState, ErrorState, LoadingState, Panel, PortalPageHeader,
  StatCard, StatusPill,
} from "../../components/PortalShell";
import { alerts } from "../../services/alertsApi";
import { clients } from "../../services/clientsApi";
import { health } from "../../services/healthApi";
import { hunting } from "../../services/huntsApi";
import { reports } from "../../services/reportsApi";

function tc(v) {
  return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}
function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }
function severityTone(v) {
  return { critical: "critical", high: "warning", medium: "info", low: "success", info: "neutral" }[v] || "neutral";
}
function statusTone(v) {
  return { open: "warning", investigating: "info", resolved: "success", false_positive: "neutral",
    generating: "warning", ready: "success", failed: "critical", running: "info" }[v] || "neutral";
}

function HealthBadge({ status }) {
  if (!status) return <StatusPill tone="neutral">Unknown</StatusPill>;
  const tone = status === "ok" ? "success" : status === "degraded" ? "warning" : "critical";
  return <StatusPill tone={tone}>{tc(status)}</StatusPill>;
}

export default function AdminDashboardPage() {
  const navigate = useNavigate();

  const [clientData, setClientData]  = useState(null);
  const [alertData, setAlertData]    = useState(null);
  const [huntData, setHuntData]      = useState(null);
  const [reportData, setReportData]  = useState(null);
  const [healthData, setHealthData]  = useState(null);
  const [loading, setLoading]        = useState(true);
  const [errors, setErrors]          = useState({});

  const load = useCallback(() => {
    setLoading(true);
    setErrors({});

    const safe = (promise, key) =>
      promise.then((r) => r.data).catch((e) => {
        setErrors((prev) => ({ ...prev, [key]: e.message || "Failed" }));
        return null;
      });

    Promise.all([
      safe(clients.list(),                         "clients"),
      safe(alerts.list({ status: "open" }),        "alerts"),
      safe(hunting.list({ status: "running" }),    "hunts"),
      safe(reports.list(),                         "reports"),
      safe(health.deep(),                          "health"),
    ]).then(([c, a, h, r, hl]) => {
      setClientData(c);
      setAlertData(a);
      setHuntData(h);
      setReportData(r);
      setHealthData(hl);
    }).finally(() => setLoading(false));
  }, []);

  useEffect(() => { load(); }, [load]);

  const criticalAlerts = alertData
    ? alertData.filter((a) => a.severity === "critical").length
    : null;
  const openAlerts    = alertData ? alertData.length : null;
  const activeHunts   = huntData  ? huntData.length : null;
  const totalClients  = clientData ? clientData.length : null;

  const awaitingReview = reportData
    ? reportData.filter((r) => r.review_status === "generated" || r.status === "ready").length
    : null;

  const overallHealth = healthData?.status ?? null;

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Admin"
          title="SOC Dashboard"
          subtitle="Platform overview — live data from connected services."
          actions={
            <button className="portal-button portal-button--secondary" onClick={load} disabled={loading}>
              {loading ? "Refreshing…" : "Refresh"}
            </button>
          }
        />

        {/* Stat cards */}
        <div className="stats-grid">
          <StatCard
            label="Total Clients"
            value={loading ? "…" : (totalClients ?? "—")}
            tone="teal"
            detail={errors.clients ? "Unavailable" : "Active tenants"}
          />
          <StatCard
            label="Critical Alerts"
            value={loading ? "…" : (criticalAlerts ?? "—")}
            tone="red"
            detail={loading ? "" : (openAlerts != null ? `${openAlerts} total open` : errors.alerts || "Unavailable")}
          />
          <StatCard
            label="Active Hunts"
            value={loading ? "…" : (activeHunts ?? "—")}
            tone="amber"
            detail={errors.hunts ? "Unavailable" : "Currently running"}
          />
          <StatCard
            label="Platform Health"
            value={loading ? "…" : <HealthBadge status={overallHealth} />}
            tone={overallHealth === "ok" ? "teal" : overallHealth ? "red" : "ice"}
            detail={errors.health ? "Health endpoint unavailable" : "All services"}
          />
        </div>

        {/* Second row */}
        <div className="dashboard-grid">
          {/* Recent open alerts */}
          <Panel
            title="Open Alerts"
            subtitle="Most recent open security alerts"
            actions={
              <button
                className="portal-button portal-button--secondary"
                onClick={() => navigate("/admin/alerts")}
              >
                View all
              </button>
            }
          >
            {loading ? <LoadingState /> :
             errors.alerts ? <ErrorState label="Could not load alerts." detail={errors.alerts} onRetry={load} /> :
             !alertData?.length ? <EmptyState label="No open alerts." /> : (
              <DataTable
                rowKey="id"
                rows={(alertData || []).slice(0, 6)}
                columns={[
                  { key: "title",    label: "Alert" },
                  { key: "severity", label: "Severity", render: (v) => <StatusPill tone={severityTone(v)}>{tc(v)}</StatusPill> },
                  { key: "status",   label: "Status",   render: (v) => <StatusPill tone={statusTone(v)}>{tc(v)}</StatusPill> },
                  { key: "created_at", label: "Date",   render: fdt },
                ]}
              />
            )}
          </Panel>

          {/* Clients summary */}
          <Panel
            title="Clients"
            subtitle="Registered tenants"
            actions={
              <button
                className="portal-button portal-button--secondary"
                onClick={() => navigate("/admin/clients")}
              >
                View all
              </button>
            }
          >
            {loading ? <LoadingState /> :
             errors.clients ? <ErrorState label="Could not load clients." detail={errors.clients} onRetry={load} /> :
             !clientData?.length ? (
               <EmptyState label="No clients yet." detail="Create the first client to get started." />
             ) : (
              <DataTable
                rowKey="id"
                rows={(clientData || []).slice(0, 6)}
                onRowClick={(row) => navigate(`/admin/clients/${row.id}`)}
                columns={[
                  { key: "name",            label: "Name" },
                  { key: "connection_type", label: "Type",   render: (v) => v ? tc(v) : "—" },
                  { key: "is_active",       label: "Status", render: (v) => <StatusPill tone={v ? "success" : "neutral"}>{v ? "Active" : "Inactive"}</StatusPill> },
                  { key: "created_at",      label: "Added",  render: fdt },
                ]}
              />
            )}
          </Panel>
        </div>

        {/* Reports awaiting review */}
        {awaitingReview != null && awaitingReview > 0 && (
          <Panel
            title={`${awaitingReview} report${awaitingReview !== 1 ? "s" : ""} awaiting review`}
            subtitle="Generated reports that have not yet been published to clients"
            actions={
              <button
                className="portal-button portal-button--primary"
                onClick={() => navigate("/admin/reports")}
              >
                Review reports
              </button>
            }
          >
            <p style={{ padding: "0.75rem 1rem", margin: 0, fontSize: ".84rem", color: "var(--text-2)" }}>
              Reports are held in review status until manually published. Navigate to Reports to review and publish.
            </p>
          </Panel>
        )}

        {/* Health details */}
        {healthData?.checks && (
          <Panel title="Service Health" subtitle="Deep health check results">
            <DataTable
              rowKey="service"
              rows={Object.entries(healthData.checks).map(([service, status]) => ({ service, status }))}
              columns={[
                { key: "service", label: "Service", render: (v) => tc(v) },
                { key: "status",  label: "Status",  render: (v) => (
                  <StatusPill tone={v === "ok" ? "success" : v === "degraded" ? "warning" : "critical"}>
                    {tc(v)}
                  </StatusPill>
                )},
              ]}
            />
          </Panel>
        )}
      </div>
    </AdminLayout>
  );
}
