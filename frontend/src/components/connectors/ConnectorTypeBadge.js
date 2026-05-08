import React from "react";
import { StatusPill } from "../PortalShell";
import { isPushConnector } from "../../utils/connectorUtils";

export default function ConnectorTypeBadge({ template }) {
  if (!template) return null;
  const push = isPushConnector(template);
  return (
    <StatusPill tone={push ? "warning" : "info"}>
      {push ? "Push-based" : "Pull connector"}
    </StatusPill>
  );
}

export function ConnectorStatusBadge({ status }) {
  const tone = {
    active:  "success", pending: "warning", error: "critical",
    disabled: "neutral", running: "info", testing: "info",
  }[status] || "neutral";
  return (
    <StatusPill tone={tone}>
      {String(status || "unknown").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase())}
    </StatusPill>
  );
}
