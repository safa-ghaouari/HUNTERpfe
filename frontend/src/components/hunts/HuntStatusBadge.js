import React from "react";
import { StatusPill } from "../PortalShell";

const TONE = {
  pending:   "warning",
  running:   "info",
  success:   "success",
  failed:    "critical",
  cancelled: "neutral",
};

export default function HuntStatusBadge({ status }) {
  if (!status) return null;
  const tone  = TONE[status] || "neutral";
  const label = status.charAt(0).toUpperCase() + status.slice(1);
  return <StatusPill tone={tone}>{label}</StatusPill>;
}
