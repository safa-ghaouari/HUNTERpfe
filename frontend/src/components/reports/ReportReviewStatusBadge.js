import React from "react";
import { StatusPill } from "../PortalShell";

const STATUS_MAP = {
  draft:            { tone: "neutral",  label: "Draft" },
  generated:        { tone: "info",     label: "Generated" },
  reviewed:         { tone: "success",  label: "Reviewed" },
  published:        { tone: "success",  label: "Published" },
  needs_revision:   { tone: "warning",  label: "Needs revision" },
  archived:         { tone: "neutral",  label: "Archived" },
};

export default function ReportReviewStatusBadge({ status }) {
  const cfg = STATUS_MAP[status] || { tone: "neutral", label: status || "—" };
  return <StatusPill tone={cfg.tone}>{cfg.label}</StatusPill>;
}
