import React from "react";

const TACTIC_COLORS = {
  "initial-access":        { bg: "#fde8e8", color: "#c0392b" },
  "execution":             { bg: "#fdf0e8", color: "#c0602b" },
  "persistence":           { bg: "#fdf8e8", color: "#a08020" },
  "privilege-escalation":  { bg: "#f0fde8", color: "#2b7a2b" },
  "defense-evasion":       { bg: "#e8fdf5", color: "#1a7a5a" },
  "credential-access":     { bg: "#e8f5fd", color: "#1a5a7a" },
  "discovery":             { bg: "#e8e8fd", color: "#3a2b9a" },
  "lateral-movement":      { bg: "#f5e8fd", color: "#7a2b9a" },
  "collection":            { bg: "#fde8f5", color: "#9a2b7a" },
  "command-and-control":   { bg: "#fde8e8", color: "#8b0000" },
  "exfiltration":          { bg: "#fff3cd", color: "#856404" },
  "impact":                { bg: "#f8d7da", color: "#721c24" },
};

export default function MitreTechniqueBadge({ techniqueId, tactic, name, size = "sm" }) {
  const tacticKey = (tactic || "").toLowerCase().replace(/\s+/g, "-");
  const style = TACTIC_COLORS[tacticKey] || { bg: "var(--surface-2)", color: "var(--text-1)" };
  const fontSize = size === "xs" ? ".74rem" : ".82rem";

  return (
    <span style={{
      display: "inline-flex",
      alignItems: "center",
      gap: ".3rem",
      padding: ".18rem .45rem",
      background: style.bg,
      color: style.color,
      borderRadius: ".3rem",
      fontSize,
      fontWeight: 600,
      fontFamily: "monospace",
      whiteSpace: "nowrap",
    }}>
      {techniqueId && <span>{techniqueId}</span>}
      {name && techniqueId && <span style={{ fontWeight: 400, fontFamily: "inherit" }}>·</span>}
      {name && <span style={{ fontFamily: "var(--font-sans, sans-serif)", fontWeight: 500 }}>{name}</span>}
    </span>
  );
}
