import React from "react";
import { Panel } from "../PortalShell";

const COARSE_STEPS = [
  {
    key:    "created",
    label:  "Created",
    isDone: () => true,
    isActive: () => false,
  },
  {
    key:    "queued",
    label:  "Queued",
    isDone:   (s) => ["running", "success", "failed", "cancelled"].includes(s),
    isActive: (s) => s === "pending",
  },
  {
    key:    "running",
    label:  "Processing",
    isDone:   (s) => ["success", "failed"].includes(s),
    isActive: (s) => s === "running",
  },
  {
    key:    "outcome",
    label:  null, // derived from status
    isDone:   (s) => ["success", "failed", "cancelled"].includes(s),
    isActive: () => false,
    isFinal:  true,
  },
];

function outcomeLabel(status) {
  if (status === "success")   return "Completed";
  if (status === "failed")    return "Failed";
  if (status === "cancelled") return "Cancelled";
  return "Pending completion";
}

function outcomeColor(status) {
  if (status === "success")   return "#22c55e";
  if (status === "failed")    return "#ef4444";
  if (status === "cancelled") return "#64748b";
  return "var(--text-2)";
}

function StepDot({ done, active, status, isFinal }) {
  let bg = "var(--surface-2)";
  let borderColor = "var(--text-3, #475569)";
  let symbol = "";

  if (done && isFinal) {
    bg = outcomeColor(status);
    borderColor = bg;
    symbol = status === "failed" ? "✕" : status === "cancelled" ? "–" : "✓";
  } else if (done) {
    bg = "#22c55e";
    borderColor = "#22c55e";
    symbol = "✓";
  } else if (active) {
    bg = "#0d9488";
    borderColor = "#0d9488";
    symbol = "▶";
  } else {
    symbol = "";
  }

  return (
    <div style={{
      width: 22,
      height: 22,
      borderRadius: "50%",
      background: bg,
      border: `2px solid ${borderColor}`,
      display: "flex",
      alignItems: "center",
      justifyContent: "center",
      fontSize: ".72rem",
      color: "#fff",
      flexShrink: 0,
    }}>
      {symbol}
    </div>
  );
}

export default function HuntProgressTimeline({ hunt, onRefresh }) {
  if (!hunt) return null;

  const status = hunt.status;

  return (
    <Panel
      title="Progress"
      actions={
        onRefresh && (
          <button
            className="portal-button portal-button--secondary portal-button--sm"
            onClick={onRefresh}
          >
            Refresh
          </button>
        )
      }
    >
      <div style={{ display: "flex", flexDirection: "column", gap: 0 }}>
        {COARSE_STEPS.map((step, i) => {
          const done    = step.isDone(status);
          const active  = step.isActive(status);
          const label   = step.isFinal ? outcomeLabel(status) : step.label;
          const color   = done
            ? (step.isFinal ? outcomeColor(status) : "#22c55e")
            : active ? "#0d9488"
            : "var(--text-2)";
          const isLast  = i === COARSE_STEPS.length - 1;

          return (
            <div key={step.key} style={{ display: "flex", gap: ".85rem", alignItems: "flex-start" }}>
              {/* Dot + connector line */}
              <div style={{ display: "flex", flexDirection: "column", alignItems: "center" }}>
                <StepDot done={done} active={active} status={status} isFinal={!!step.isFinal} />
                {!isLast && (
                  <div style={{ width: 2, flex: 1, minHeight: 28, background: done ? "#22c55e" : "var(--border)", margin: "2px 0" }} />
                )}
              </div>

              {/* Label */}
              <div style={{ paddingTop: 3, paddingBottom: isLast ? 0 : 28 }}>
                <div style={{ fontWeight: done || active ? 600 : 400, color, fontSize: ".9rem" }}>
                  {label}
                </div>
                {active && (
                  <div style={{ fontSize: ".8rem", color: "var(--text-2)", marginTop: ".15rem" }}>
                    In progress…
                  </div>
                )}
                {step.isFinal && status === "success" && hunt.finished_at && (
                  <div style={{ fontSize: ".8rem", color: "var(--text-2)", marginTop: ".15rem" }}>
                    {new Date(hunt.finished_at).toLocaleString()}
                  </div>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {status === "running" && (
        <div style={{ marginTop: ".75rem", fontSize: ".82rem", color: "var(--text-2)", borderTop: "1px solid var(--border)", paddingTop: ".6rem" }}>
          ℹ Detailed step progress is not reported by the backend at this time. This view reflects the coarse execution status. Use Refresh to update.
        </div>
      )}

      {hunt.error_message && (
        <div style={{ marginTop: "1rem", background: "rgba(239,68,68,.08)", border: "1px solid rgba(239,68,68,.25)", borderRadius: ".4rem", padding: ".75rem 1rem" }}>
          <div style={{ fontWeight: 600, color: "#dc2626", marginBottom: ".4rem" }}>Error details</div>
          <pre style={{ margin: 0, fontSize: ".82rem", whiteSpace: "pre-wrap", wordBreak: "break-word", color: "#dc2626" }}>
            {hunt.error_message}
          </pre>
        </div>
      )}
    </Panel>
  );
}
