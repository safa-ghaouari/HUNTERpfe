import React from "react";
import { StatusPill } from "../PortalShell";

const STATUS_MAP = {
  ok:            { tone: "success",  label: "OK" },
  degraded:      { tone: "warning",  label: "Degraded" },
  unavailable:   { tone: "critical", label: "Unavailable" },
  disabled:      { tone: "neutral",  label: "Disabled" },
  misconfigured: { tone: "warning",  label: "Misconfigured" },
  error:         { tone: "critical", label: "Error" },
  unknown:       { tone: "neutral",  label: "Unknown" },
};

export default function HealthStatusBadge({ status }) {
  const cfg = STATUS_MAP[status] || { tone: "neutral", label: status || "Unknown" };
  return <StatusPill tone={cfg.tone}>{cfg.label}</StatusPill>;
}
