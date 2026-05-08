import React from "react";
import { StatusPill } from "../PortalShell";

const STATUS_CFG = {
  open:           { tone: "warning",  label: "Open" },
  investigating:  { tone: "info",     label: "In Triage" },
  suspicious:     { tone: "warning",  label: "Suspicious" },
  true_positive:  { tone: "critical", label: "True Positive" },
  false_positive: { tone: "neutral",  label: "False Positive" },
  escalated:      { tone: "critical", label: "Escalated" },
  resolved:       { tone: "success",  label: "Resolved" },
  closed:         { tone: "neutral",  label: "Closed" },
};

export default function AlertStatusBadge({ status }) {
  if (!status) return null;
  const cfg = STATUS_CFG[status] || { tone: "neutral", label: status };
  return <StatusPill tone={cfg.tone}>{cfg.label}</StatusPill>;
}
