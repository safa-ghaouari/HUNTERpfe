import React from "react";
import { StatusPill } from "../PortalShell";

function tone(score) {
  if (score >= 80) return "critical";
  if (score >= 60) return "warning";
  if (score >= 40) return "info";
  return "success";
}

export default function RiskScoreBadge({ score }) {
  if (score == null) return null;
  return <StatusPill tone={tone(score)}>{score}/100</StatusPill>;
}
