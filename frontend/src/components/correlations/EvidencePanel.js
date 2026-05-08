import React, { useState } from "react";

const SECRET_KEY = /password|secret|token|key|credential|auth|bearer|apikey/i;

function sanitize(obj) {
  if (!obj || typeof obj !== "object") return obj;
  if (Array.isArray(obj)) return obj.map(sanitize);
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    out[k] = SECRET_KEY.test(k) ? "[redacted]" : (typeof v === "object" && v !== null ? sanitize(v) : v);
  }
  return out;
}

export default function EvidencePanel({ evidence, title = "Evidence" }) {
  const [expanded, setExpanded] = useState(false);

  if (!evidence || Object.keys(evidence).length === 0) {
    return <div style={{ color: "var(--text-2)", fontSize: ".9rem" }}>No evidence data.</div>;
  }

  const safe  = sanitize(evidence);
  const count = Object.keys(evidence).length;

  return (
    <div>
      <button
        type="button"
        onClick={() => setExpanded((e) => !e)}
        style={{ background: "none", border: "none", cursor: "pointer", color: "var(--teal, #0d9488)", fontSize: ".9rem", padding: 0, textDecoration: "underline" }}
      >
        {expanded ? "▼ Hide" : "▶ Show"} {title.toLowerCase()} ({count} field{count !== 1 ? "s" : ""})
      </button>
      {expanded && (
        <pre style={{
          marginTop: ".5rem",
          fontSize: ".82rem",
          background: "var(--surface-2)",
          padding: ".75rem",
          borderRadius: ".4rem",
          overflowX: "auto",
          whiteSpace: "pre-wrap",
          wordBreak: "break-word",
          maxHeight: 400,
          overflowY: "auto",
        }}>
          {JSON.stringify(safe, null, 2)}
        </pre>
      )}
    </div>
  );
}
