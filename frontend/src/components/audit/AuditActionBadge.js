import React from "react";
import { StatusPill } from "../PortalShell";

const ACTION_TONE = {
  create:  "success",
  update:  "info",
  delete:  "critical",
  login:   "neutral",
  logout:  "neutral",
  publish: "success",
  archive: "neutral",
  run:     "info",
  triage:  "info",
  review:  "info",
  escalate:"warning",
  close:   "neutral",
  export:  "neutral",
  import:  "info",
};

export default function AuditActionBadge({ action }) {
  if (!action) return <StatusPill tone="neutral">—</StatusPill>;
  const key = action.split(".").pop().toLowerCase();
  const tone = ACTION_TONE[key] || "neutral";
  return <StatusPill tone={tone}>{action}</StatusPill>;
}
