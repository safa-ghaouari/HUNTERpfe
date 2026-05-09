import React from "react";
import { DataTable, Panel } from "../PortalShell";
import HealthStatusBadge from "./HealthStatusBadge";

function tc(v) {
  return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

function normalizeChecks(checks) {
  if (!checks) return [];
  if (Array.isArray(checks)) return checks;
  return Object.entries(checks).map(([name, val]) => {
    if (typeof val === "string") return { name, status: val };
    if (typeof val === "object") return { name, status: val.status || "unknown", latency_ms: val.latency_ms, detail: val.detail || val.message };
    return { name, status: "unknown" };
  });
}

export function HealthServicesTable({ title, checks, emptyLabel }) {
  const rows = normalizeChecks(checks);
  if (!rows.length) {
    return (
      <Panel title={title}>
        <div style={{ color: "var(--text-2)", fontSize: ".9rem" }}>{emptyLabel || "No services reported."}</div>
      </Panel>
    );
  }

  return (
    <Panel title={title}>
      <DataTable
        rowKey="name"
        rows={rows}
        columns={[
          { key: "name",       label: "Service",    render: (v) => tc(v) },
          { key: "status",     label: "Status",     render: (v) => <HealthStatusBadge status={v} /> },
          { key: "latency_ms", label: "Latency",    render: (v) => v != null ? `${v}ms` : "—" },
          {
            key: "detail",
            label: "Detail",
            render: (v) => v
              ? <span style={{ fontSize: ".82rem", color: "var(--text-2)" }}>{String(v).slice(0, 80)}</span>
              : "—",
          },
        ]}
      />
    </Panel>
  );
}

export default HealthServicesTable;
