import React from "react";
import { StatusPill } from "../PortalShell";

const TONE = {
  light:      "success",
  medium:     "info",
  heavy:      "warning",
  very_heavy: "critical",
};

const LABEL = {
  light:      "Light",
  medium:     "Medium",
  heavy:      "Heavy",
  very_heavy: "Very heavy",
};

export default function ResourceWeightBadge({ weight }) {
  if (!weight) return null;
  return (
    <StatusPill tone={TONE[weight] || "neutral"}>
      {LABEL[weight] || weight}
    </StatusPill>
  );
}
