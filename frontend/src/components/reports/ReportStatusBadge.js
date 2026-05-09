import React from "react";
import { StatusPill } from "../PortalShell";

const STATUS_MAP = {
  draft:       { tone: "neutral",  label: "Draft" },
  generated:   { tone: "info",     label: "Generated" },
  processing:  { tone: "info",     label: "Processing" },
  ready:       { tone: "success",  label: "Ready" },
  failed:      { tone: "critical", label: "Failed" },
  archived:    { tone: "neutral",  label: "Archived" },
};

export default function ReportStatusBadge({ status }) {
  const cfg = STATUS_MAP[status] || { tone: "neutral", label: status || "—" };
  return <StatusPill tone={cfg.tone}>{cfg.label}</StatusPill>;
}
