// Shared badge/pill palette — dark cyber theme
// Each entry: bg (subtle fill), border (outlined ring), text (semantic color), dot (indicator dot)
export const SEVERITY_PALETTE = {
  critical: { bg: "rgba(255,77,114,0.08)",  border: "rgba(255,77,114,0.42)",  text: "#ff4d72", dot: "#ff4d72" },
  high:     { bg: "rgba(255,140,60,0.08)",  border: "rgba(255,140,60,0.42)",  text: "#ff8c3c", dot: "#ff8c3c" },
  medium:   { bg: "rgba(255,184,77,0.08)",  border: "rgba(255,184,77,0.42)",  text: "#ffb84d", dot: "#ffb84d" },
  low:      { bg: "rgba(0,212,160,0.08)",   border: "rgba(0,212,160,0.42)",   text: "#00d4a0", dot: "#00d4a0" },
  info:     { bg: "rgba(77,148,255,0.08)",  border: "rgba(77,148,255,0.42)",  text: "#4d94ff", dot: "#4d94ff" },
};

// Reusable inline badge style builder — use for non-StatusPill inline badges
export function severityBadgeStyle(severity) {
  const s = SEVERITY_PALETTE[severity] || SEVERITY_PALETTE.info;
  return {
    display: "inline-flex", alignItems: "center",
    padding: ".15rem .52rem", borderRadius: 999,
    fontSize: ".7rem", fontWeight: 700, letterSpacing: ".02em", whiteSpace: "nowrap",
    background: s.bg, color: s.text, border: `1px solid ${s.border}`,
  };
}

// Reusable banner/container style (larger colored section, not a pill)
export function severityBannerStyle(severity) {
  const s = SEVERITY_PALETTE[severity] || SEVERITY_PALETTE.info;
  return {
    background: s.bg,
    border: `1px solid ${s.border}`,
    color: s.text,
  };
}
