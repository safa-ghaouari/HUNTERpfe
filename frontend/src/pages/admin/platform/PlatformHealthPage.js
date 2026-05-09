import React, { useCallback, useEffect, useState } from "react";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  EmptyState, ErrorState, LoadingState, Panel, PortalPageHeader, StatusPill,
} from "../../../components/PortalShell";
import HealthStatusBadge from "../../../components/health/HealthStatusBadge";
import { HealthServicesTable } from "../../../components/health/HealthServicesTable";
import { health } from "../../../services/healthApi";

function tc(v) {
  return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

const CORE_SERVICES = ["database", "postgres", "postgresql", "redis", "celery", "minio", "vault"];
const OPTIONAL_SERVICES = [
  "elasticsearch", "kibana", "logstash", "misp", "opencti",
  "thehive", "cortex", "shuffle", "ollama", "vpn", "nlp",
];

function partitionChecks(checks) {
  if (!checks) return { core: {}, optional: {}, other: {} };
  const core = {}, optional = {}, other = {};
  Object.entries(checks).forEach(([k, v]) => {
    const lk = k.toLowerCase();
    if (CORE_SERVICES.some((s) => lk.includes(s))) core[k] = v;
    else if (OPTIONAL_SERVICES.some((s) => lk.includes(s))) optional[k] = v;
    else other[k] = v;
  });
  return { core, optional, other };
}

function SummaryBar({ data }) {
  const status = data?.status;
  const tone = status === "ok" ? "success" : status === "degraded" ? "warning" : status ? "critical" : "neutral";
  const bg = {
    success: "#d1fae5", warning: "#fef3c7", critical: "#fee2e2", neutral: "var(--surface-2)",
  }[tone];
  const color = {
    success: "#065f46", warning: "#92400e", critical: "#7f1d1d", neutral: "var(--text-1)",
  }[tone];

  return (
    <div style={{
      padding: "1rem 1.25rem",
      background: bg, color, borderRadius: ".6rem",
      display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: ".5rem",
    }}>
      <div>
        <div style={{ fontWeight: 700, fontSize: "1.05rem" }}>
          {status === "ok" ? "All core services healthy" :
           status === "degraded" ? "Some services degraded — check below" :
           status ? "Platform health issue detected" : "Health status unknown"}
        </div>
        {data?.version && (
          <div style={{ fontSize: ".82rem", marginTop: ".2rem", opacity: .8 }}>Backend v{data.version}</div>
        )}
      </div>
      <HealthStatusBadge status={status} />
    </div>
  );
}

export default function PlatformHealthPage() {
  const [basicData,    setBasicData]    = useState(null);
  const [deepData,     setDeepData]     = useState(null);
  const [platformData, setPlatformData] = useState(null);
  const [loading,      setLoading]      = useState(true);
  const [errors,       setErrors]       = useState({});
  const [lastChecked,  setLastChecked]  = useState(null);

  const load = useCallback(() => {
    setLoading(true);
    setErrors({});

    const safe = (promise, key) =>
      promise.then((r) => r.data).catch((e) => {
        setErrors((prev) => ({ ...prev, [key]: e.response?.data?.detail || e.message || "Unavailable" }));
        return null;
      });

    Promise.all([
      safe(health.basic(),    "basic"),
      safe(health.deep(),     "deep"),
      safe(health.platform(), "platform"),
    ]).then(([b, d, p]) => {
      setBasicData(b);
      setDeepData(d);
      setPlatformData(p);
      setLastChecked(new Date().toLocaleString());
    }).finally(() => setLoading(false));
  }, []);

  useEffect(() => { load(); }, [load]);

  const source = deepData || basicData || platformData;
  const { core, optional, other } = partitionChecks(source?.checks || source?.services);

  const warnings = source?.warnings || [];
  const retention = source?.retention;
  const scheduling = source?.scheduling || source?.celery_beat;

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="System"
          title="Platform Health"
          subtitle={lastChecked ? `Last checked: ${lastChecked}` : "Real-time service status"}
          actions={
            <button className="portal-button portal-button--secondary" onClick={load} disabled={loading}>
              {loading ? "Refreshing…" : "Refresh"}
            </button>
          }
        />

        {loading ? <LoadingState label="Checking services…" /> : (
          <>
            <SummaryBar data={source} />

            {warnings.length > 0 && (
              <Panel title="Warnings">
                <ul style={{ margin: 0, paddingLeft: "1.25rem" }}>
                  {warnings.map((w, i) => (
                    <li key={i} style={{ fontSize: ".9rem", color: "var(--warning, #b45309)", marginBottom: ".25rem" }}>{w}</li>
                  ))}
                </ul>
              </Panel>
            )}

            <HealthServicesTable
              title="Core services"
              checks={core}
              emptyLabel="No core service data returned."
            />

            <HealthServicesTable
              title="Optional profiles"
              checks={optional}
              emptyLabel="No optional services configured. This is expected if running in minimal mode."
            />

            {Object.keys(other).length > 0 && (
              <HealthServicesTable
                title="Other services"
                checks={other}
              />
            )}

            {(retention || scheduling) && (
              <Panel title="Platform configuration">
                {retention && (
                  <div style={{ marginBottom: ".75rem" }}>
                    <div style={{ fontSize: ".78rem", fontWeight: 700, textTransform: "uppercase", color: "var(--text-2)", marginBottom: ".35rem" }}>
                      Retention
                    </div>
                    <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap" }}>
                      <StatusPill tone={retention.enabled ? "success" : "neutral"}>
                        {retention.enabled ? "Enabled" : "Disabled"}
                      </StatusPill>
                      {retention.raw_log_days && (
                        <span style={{ fontSize: ".82rem", color: "var(--text-2)" }}>Logs: {retention.raw_log_days}d</span>
                      )}
                      {retention.audit_log_days && (
                        <span style={{ fontSize: ".82rem", color: "var(--text-2)" }}>Audit: {retention.audit_log_days}d</span>
                      )}
                    </div>
                  </div>
                )}
                {scheduling && (
                  <div>
                    <div style={{ fontSize: ".78rem", fontWeight: 700, textTransform: "uppercase", color: "var(--text-2)", marginBottom: ".35rem" }}>
                      Celery Beat / Scheduling
                    </div>
                    <StatusPill tone={scheduling === "ok" || scheduling?.status === "ok" ? "success" : "warning"}>
                      {tc(typeof scheduling === "string" ? scheduling : scheduling?.status || "unknown")}
                    </StatusPill>
                  </div>
                )}
              </Panel>
            )}

            {errors.deep && errors.basic && errors.platform && (
              <ErrorState
                label="Health endpoints unreachable."
                detail="All health endpoints returned errors. The backend may be down."
                onRetry={load}
              />
            )}

            <Panel title="About optional services">
              <p style={{ margin: 0, fontSize: ".9rem", lineHeight: 1.6, color: "var(--text-2)" }}>
                Optional services (MISP, OpenCTI, TheHive, Cortex, Shuffle, Ollama, VPN) may appear
                as <strong>disabled</strong> or <strong>unavailable</strong> by design. Services marked
                disabled are not configured in this deployment and pose no operational risk.
                Only <strong>core services</strong> (PostgreSQL, Redis, Vault, MinIO) affect platform
                stability when unavailable.
              </p>
            </Panel>
          </>
        )}
      </div>
    </AdminLayout>
  );
}
