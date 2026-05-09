import React, { useState } from "react";
import { Panel } from "../PortalShell";

const SECRET_KEY = /password|secret|token|key|credential|auth|bearer|apikey/i;

function sanitize(obj) {
  if (!obj || typeof obj !== "object") return obj;
  if (Array.isArray(obj)) return obj.map(sanitize);
  return Object.fromEntries(
    Object.entries(obj).map(([k, v]) => [k, SECRET_KEY.test(k) ? "[redacted]" : sanitize(v)])
  );
}

// Ordered section keys with display labels
const KNOWN_SECTIONS = [
  ["executive_summary",  "Executive Summary"],
  ["hunt_scope",         "Hunt Scope"],
  ["threat_summary",     "Threat Summary"],
  ["iocs",               "Indicators of Compromise"],
  ["correlations",       "Correlations"],
  ["assets",             "Assets"],
  ["risk_breakdown",     "Risk Breakdown"],
  ["alert_triage",       "Alert Triage"],
  ["mitre",              "MITRE ATT&CK"],
  ["sigma",              "Sigma Matches"],
  ["enrichment",         "Enrichment"],
  ["recommendations",    "Recommendations"],
  ["appendix",           "Appendix"],
];

function TextSection({ value }) {
  if (typeof value === "string") {
    return <p style={{ margin: 0, fontSize: ".9rem", lineHeight: 1.7 }}>{value}</p>;
  }
  return <CollapsibleJson value={value} />;
}

function ListSection({ value }) {
  if (!Array.isArray(value)) return <TextSection value={value} />;
  if (value.length === 0) return <div style={{ color: "var(--text-2)", fontSize: ".9rem" }}>None.</div>;

  // If array of strings, render as bullet list
  if (typeof value[0] === "string") {
    return (
      <ul style={{ margin: 0, paddingLeft: "1.25rem" }}>
        {value.map((item, i) => (
          <li key={i} style={{ fontSize: ".9rem", marginBottom: ".2rem" }}>{item}</li>
        ))}
      </ul>
    );
  }

  // Array of objects: render as mini-table of first few string keys
  const keys = Object.keys(value[0]).filter((k) => typeof value[0][k] !== "object").slice(0, 5);
  return (
    <div style={{ overflowX: "auto" }}>
      <table style={{ width: "100%", borderCollapse: "collapse", fontSize: ".85rem" }}>
        <thead>
          <tr>
            {keys.map((k) => (
              <th key={k} style={{ textAlign: "left", padding: ".3rem .5rem", borderBottom: "1px solid var(--border)", color: "var(--text-2)", fontWeight: 600, fontSize: ".78rem", textTransform: "uppercase" }}>
                {k.replaceAll("_", " ")}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {value.slice(0, 50).map((row, i) => (
            <tr key={i} style={{ borderBottom: "1px solid var(--border)" }}>
              {keys.map((k) => (
                <td key={k} style={{ padding: ".3rem .5rem", verticalAlign: "top" }}>
                  {String(row[k] ?? "—")}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      {value.length > 50 && (
        <div style={{ fontSize: ".8rem", color: "var(--text-2)", marginTop: ".35rem" }}>
          Showing first 50 of {value.length} items.
        </div>
      )}
    </div>
  );
}

function CollapsibleJson({ value }) {
  const [expanded, setExpanded] = useState(false);
  const safe = sanitize(value);
  const preview = JSON.stringify(safe).slice(0, 80);

  return (
    <div>
      <div style={{ display: "flex", alignItems: "center", gap: ".5rem", marginBottom: ".35rem" }}>
        <span style={{ fontSize: ".82rem", color: "var(--text-2)", fontFamily: "monospace" }}>
          {expanded ? "" : preview + (JSON.stringify(safe).length > 80 ? "…" : "")}
        </span>
        <button
          className="portal-button portal-button--secondary portal-button--sm"
          onClick={() => setExpanded((s) => !s)}
          style={{ flexShrink: 0 }}
        >
          {expanded ? "Collapse" : "Expand"}
        </button>
      </div>
      {expanded && (
        <pre style={{
          margin: 0, padding: ".75rem", background: "var(--surface-2)", borderRadius: ".4rem",
          fontSize: ".8rem", overflowX: "auto", whiteSpace: "pre-wrap", wordBreak: "break-all",
          maxHeight: "400px", overflow: "auto",
        }}>
          {JSON.stringify(safe, null, 2)}
        </pre>
      )}
    </div>
  );
}

function SectionRenderer({ sectionKey, value }) {
  if (value == null || value === "") {
    return <div style={{ color: "var(--text-2)", fontSize: ".9rem" }}>No data for this section.</div>;
  }

  if (typeof value === "string") return <TextSection value={value} />;
  if (Array.isArray(value)) return <ListSection value={value} />;
  if (typeof value === "object") {
    // Special handling for known object-shaped sections
    if (value.summary || value.text || value.content) {
      return (
        <div>
          {(value.summary || value.text || value.content) && (
            <p style={{ margin: "0 0 .5rem", fontSize: ".9rem", lineHeight: 1.7 }}>
              {value.summary || value.text || value.content}
            </p>
          )}
          {value.items && <ListSection value={value.items} />}
        </div>
      );
    }
    return <CollapsibleJson value={value} />;
  }

  return <div style={{ fontSize: ".9rem" }}>{String(value)}</div>;
}

function SectionBlock({ label, value }) {
  const [open, setOpen] = useState(true);

  return (
    <div style={{ borderBottom: "1px solid var(--border)", paddingBottom: "1rem", marginBottom: "1rem" }}>
      <button
        onClick={() => setOpen((s) => !s)}
        style={{
          background: "none", border: "none", cursor: "pointer",
          display: "flex", alignItems: "center", gap: ".4rem",
          marginBottom: open ? ".6rem" : 0, padding: 0,
        }}
      >
        <span style={{ fontSize: ".78rem", fontWeight: 700, textTransform: "uppercase", color: "var(--text-2)" }}>
          {label}
        </span>
        <span style={{ fontSize: ".75rem", color: "var(--text-2)" }}>{open ? "▲" : "▼"}</span>
      </button>
      {open && <SectionRenderer sectionKey={label} value={value} />}
    </div>
  );
}

export default function ReportSectionsPanel({ sections }) {
  if (!sections || typeof sections !== "object" || Object.keys(sections).length === 0) {
    return (
      <Panel title="Report sections">
        <div style={{ color: "var(--text-2)", fontSize: ".9rem" }}>No structured sections available.</div>
      </Panel>
    );
  }

  const knownKeys  = KNOWN_SECTIONS.filter(([k]) => sections[k] != null);
  const unknownKeys = Object.keys(sections)
    .filter((k) => !KNOWN_SECTIONS.some(([sk]) => sk === k))
    .map((k) => [k, k.replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase())]);

  return (
    <Panel title="Report sections">
      {knownKeys.map(([key, label]) => (
        <SectionBlock key={key} label={label} value={sections[key]} />
      ))}
      {unknownKeys.map(([key, label]) => (
        <SectionBlock key={key} label={label} value={sections[key]} />
      ))}
    </Panel>
  );
}
