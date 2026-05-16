import React from "react";

const TACTIC_COLORS = {
  "initial-access":        { border: "rgba(255,77,114,0.42)",  text: "#ff4d72" },
  "execution":             { border: "rgba(255,140,60,0.42)",  text: "#ff8c3c" },
  "persistence":           { border: "rgba(255,184,77,0.42)",  text: "#ffb84d" },
  "privilege-escalation":  { border: "rgba(0,212,160,0.42)",   text: "#00d4a0" },
  "defense-evasion":       { border: "rgba(77,148,255,0.42)",  text: "#4d94ff" },
  "credential-access":     { border: "rgba(255,77,114,0.42)",  text: "#ff4d72" },
  "discovery":             { border: "rgba(77,148,255,0.42)",  text: "#4d94ff" },
  "lateral-movement":      { border: "rgba(176,102,255,0.42)", text: "#b066ff" },
  "collection":            { border: "rgba(255,140,60,0.42)",  text: "#ff8c3c" },
  "command-and-control":   { border: "rgba(255,77,114,0.42)",  text: "#ff4d72" },
  "exfiltration":          { border: "rgba(255,184,77,0.42)",  text: "#ffb84d" },
  "impact":                { border: "rgba(255,77,114,0.42)",  text: "#ff4d72" },
};

const DEFAULT_STYLE = { border: "rgba(90,120,152,0.4)", text: "var(--text-2)" };

export default function MitreTechniqueBadge({ techniqueId, tactic, name, size = "sm" }) {
  const tacticKey = (tactic || "").toLowerCase().replace(/\s+/g, "-");
  const style = TACTIC_COLORS[tacticKey] || DEFAULT_STYLE;
  const fontSize = size === "xs" ? ".74rem" : ".82rem";

  return (
    <span style={{
      display: "inline-flex",
      alignItems: "center",
      gap: ".3rem",
      padding: ".18rem .48rem",
      background: "transparent",
      color: style.text,
      border: `1px solid ${style.border}`,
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
