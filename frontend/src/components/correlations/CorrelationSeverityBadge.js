import React from "react";
import { StatusPill } from "../PortalShell";

const TONE = {
  critical: "critical",
  high:     "warning",
  medium:   "info",
  low:      "success",
  info:     "neutral",
};

export default function CorrelationSeverityBadge({ severity }) {
  if (!severity) return null;
  const tone  = TONE[severity] || "neutral";
  const label = severity.charAt(0).toUpperCase() + severity.slice(1);
  return <StatusPill tone={tone}>{label}</StatusPill>;
}
