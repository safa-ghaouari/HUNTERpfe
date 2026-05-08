import React from "react";
import { StatusPill } from "../PortalShell";

const VERDICT_CFG = {
  true_positive:  { tone: "critical", label: "True Positive" },
  false_positive: { tone: "success",  label: "False Positive" },
  suspicious:     { tone: "warning",  label: "Suspicious" },
  undetermined:   { tone: "neutral",  label: "Undetermined" },
};

export default function AlertVerdictBadge({ verdict }) {
  if (!verdict) return null;
  const cfg = VERDICT_CFG[verdict] || { tone: "neutral", label: verdict };
  return <StatusPill tone={cfg.tone}>{cfg.label}</StatusPill>;
}
