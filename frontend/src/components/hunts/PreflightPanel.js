import React from "react";
import { Panel, StatusPill } from "../PortalShell";

const STATUS_CONFIG = {
  ok: {
    icon: "✓",
    text: "All systems ready",
    bg: "rgba(34,197,94,.1)",
    border: "rgba(34,197,94,.3)",
    color: "#16a34a",
  },
  degraded: {
    icon: "⚠",
    text: "Degraded — some optional features unavailable",
    bg: "rgba(234,179,8,.1)",
    border: "rgba(234,179,8,.3)",
    color: "#d97706",
  },
  blocked: {
    icon: "✕",
    text: "Blocked — cannot run",
    bg: "rgba(239,68,68,.1)",
    border: "rgba(239,68,68,.3)",
    color: "#dc2626",
  },
};

function StatusBanner({ status }) {
  const cfg = STATUS_CONFIG[status] || {
    icon: "?", text: "Unknown status",
    bg: "var(--surface-2)", border: "var(--border)", color: "var(--text-2)",
  };
  return (
    <div style={{ background: cfg.bg, border: `1px solid ${cfg.border}`, borderRadius: ".5rem", padding: ".85rem 1.1rem", marginBottom: "1rem", display: "flex", gap: ".75rem", alignItems: "center" }}>
      <span style={{ fontSize: "1.3rem", color: cfg.color, lineHeight: 1 }}>{cfg.icon}</span>
      <span style={{ fontWeight: 700, color: cfg.color, fontSize: ".95rem" }}>{cfg.text}</span>
    </div>
  );
}

function IssueList({ items, label, bgColor, textColor }) {
  if (!items || items.length === 0) return null;
  return (
    <div style={{ marginBottom: "1rem" }}>
      <div style={{ fontSize: ".78rem", fontWeight: 700, letterSpacing: ".06em", textTransform: "uppercase", color: "var(--text-2)", marginBottom: ".4rem" }}>
        {label}
      </div>
      <div style={{ background: bgColor, borderRadius: ".4rem", padding: ".6rem .85rem" }}>
        <ul style={{ margin: 0, paddingLeft: "1.25rem" }}>
          {items.map((item, i) => (
            <li key={i} style={{ fontSize: ".9rem", color: textColor, marginBottom: ".2rem" }}>{item}</li>
          ))}
        </ul>
      </div>
    </div>
  );
}

const COMPONENT_KEYS = [
  "celery", "redis", "vault", "elasticsearch", "logstash",
  "misp", "opencti", "thehive", "cortex", "shuffle", "ollama", "vpn",
];

function ComponentsGrid({ components }) {
  if (!components) return null;
  const entries = Object.entries(components).filter(([k]) => COMPONENT_KEYS.includes(k));
  if (!entries.length) return null;

  return (
    <div style={{ marginTop: ".5rem" }}>
      <div style={{ fontSize: ".78rem", fontWeight: 700, letterSpacing: ".06em", textTransform: "uppercase", color: "var(--text-2)", marginBottom: ".5rem" }}>
        Component health
      </div>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(155px, 1fr))", gap: ".4rem" }}>
        {entries.map(([key, val]) => {
          const ok = val === true || val === "ok" || val?.status === "ok" || val?.healthy === true;
          return (
            <div key={key} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: ".4rem .7rem", background: "var(--surface-2)", borderRadius: ".4rem", fontSize: ".87rem" }}>
              <span style={{ textTransform: "capitalize" }}>{key}</span>
              <StatusPill tone={ok ? "success" : "critical"}>{ok ? "OK" : "Down"}</StatusPill>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export default function PreflightPanel({ preflight }) {
  if (!preflight) return null;

  return (
    <Panel title="Preflight check">
      <StatusBanner status={preflight.status} />

      <IssueList
        items={preflight.blocking}
        label="Blocking issues"
        bgColor="rgba(239,68,68,.08)"
        textColor="#dc2626"
      />
      <IssueList
        items={preflight.warnings}
        label="Warnings"
        bgColor="rgba(234,179,8,.08)"
        textColor="#d97706"
      />
      <IssueList
        items={preflight.optional_missing}
        label="Optional features unavailable"
        bgColor="var(--surface-2)"
        textColor="var(--text-2)"
      />

      <ComponentsGrid components={preflight.components} />
    </Panel>
  );
}
