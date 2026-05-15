import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import AdminLayout from "../../components/layouts/AdminLayout";
import {
  FormField, FormInput, FormSelect, Icon, LoadingState,
  PortalPageHeader, useToast,
} from "../../components/PortalShell";
import { hunts } from "../../services/huntsApi";
import { clients as clientsApi } from "../../services/clientsApi";
import { hypotheses as hypothesesApi } from "../../services/hypothesisApi";

// Inline SVG for icons not in PortalShell's set
function SvgIcon({ path, size = 16, color = "currentColor", paths }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none"
      stroke={color} strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {paths
        ? paths.map((d, i) => <path key={i} d={d} />)
        : <path d={path} />}
    </svg>
  );
}

// Mapped icon paths for pipeline + steps
const LAUNCH_ICONS = {
  // Steps
  client:     { paths: ["M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2","M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8","M22 21v-2a4 4 0 0 0-3-3.86","M16 3.13a4 4 0 0 1 0 7.75"] },
  hypothesis: { path: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" },
  parameters: { path: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zm7.4 0a1.7 1.7 0 0 0 .34 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.7 1.7 0 0 0-1.82-.34 1.7 1.7 0 0 0-1 1.52V21a2 2 0 1 1-4 0v-.09a1.7 1.7 0 0 0-1-1.52 1.7 1.7 0 0 0-1.82.34l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.7 1.7 0 0 0 4.6 15a1.7 1.7 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.7 1.7 0 0 0 4.6 9a1.7 1.7 0 0 0-.34-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.7 1.7 0 0 0 9 4.6a1.7 1.7 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.7 1.7 0 0 0 1 1.51 1.7 1.7 0 0 0 1.82-.34l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.7 1.7 0 0 0 19.4 9a1.7 1.7 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.7 1.7 0 0 0-1.51 1z" },
  launch:     { path: "M13 2L3 14h7l-1 8 12-14h-7l1-6z" },
  // Pipeline
  collection: { path: "M12 2a10 10 0 1 0 10 10A10 10 0 0 0 12 2zm0 0c2.6 2.3 4 5.7 4 10s-1.4 7.7-4 10c-2.6-2.3-4-5.7-4-10s1.4-7.7 4-10zM2 12h20" },
  nlp:        { paths: ["M12 2a2 2 0 0 1 2 2c0 .74-.4 1.38-1 1.73V7h1a7 7 0 0 1 7 7h1a1 1 0 0 1 1 1v3a1 1 0 0 1-1 1h-1v1a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-1H2a1 1 0 0 1-1-1v-3a1 1 0 0 1 1-1h1a7 7 0 0 1 7-7h1V5.73A2 2 0 0 1 10 4a2 2 0 0 1 2-2z","M9 14h.01","M15 14h.01"] },
  correlate:  { paths: ["M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71","M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"] },
  enrichment: { paths: ["M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16z","m21 21-4.35-4.35"] },
  report:     { paths: ["M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z","M14 2v6h6","M16 13H8","M16 17H8","M10 9H8"] },
};

// ── Static config ──────────────────────────────────────────────────────────

const STEPS = [
  { n: 1, key: "client",     label: "Target Client",     iconKey: "client"     },
  { n: 2, key: "hypothesis", label: "Threat Hypothesis", iconKey: "hypothesis" },
  { n: 3, key: "parameters", label: "Hunt Parameters",   iconKey: "parameters" },
  { n: 4, key: "launch",     label: "Review & Launch",   iconKey: "launch"     },
];

const PIPELINE_PHASES = [
  {
    iconKey: "collection", name: "CTI Collection", color: "#0ea5e9",
    desc: "Automatically fetches threat intelligence from public sources",
    detail: "RSS feeds · Security blogs · OSINT platforms · Threat intel feeds",
  },
  {
    iconKey: "nlp", name: "AI / NLP Processing", color: "#8b5cf6",
    desc: "AI analyzes and categorizes collected content",
    detail: "IoC extraction · Pattern detection · Content classification · Summaries",
  },
  {
    iconKey: "correlate", name: "Correlation", color: "#f59e0b",
    desc: "Matches extracted IoCs against client environment logs",
    detail: "Log matching · Behavioral analysis · Alert generation · MITRE mapping",
  },
  {
    iconKey: "enrichment", name: "Enrichment", color: "#10b981",
    desc: "Enriches findings with additional threat context",
    detail: "VirusTotal · Threat reputation · CVE data · Geo-location",
  },
  {
    iconKey: "report", name: "Report Generation", color: "#ec4899",
    desc: "Produces a structured, MITRE ATT&CK aligned analyst report",
    detail: "ATT&CK navigator · Executive summary · IoC list · Recommendations",
  },
];

const JOB_TYPE_OPTS = [
  { value: "full_hunt",   label: "Full hunt — all 5 phases (recommended)" },
  { value: "collection",  label: "Collection only — fetch CTI feeds" },
  { value: "nlp",         label: "NLP only — extract IoCs from existing data" },
  { value: "correlation", label: "Correlation only — match IoCs against logs" },
  { value: "report_gen",  label: "Report generation only" },
];

const CATEGORY_LABELS = {
  brute_force:       { label: "Brute Force",       icon: "🔑", color: "#f59e0b" },
  credential_access: { label: "Credential Access",  icon: "🔓", color: "#ef4444" },
  lateral_movement:  { label: "Lateral Movement",   icon: "➡️",  color: "#8b5cf6" },
  persistence:       { label: "Persistence",        icon: "🔒", color: "#6366f1" },
  execution:         { label: "Execution",           icon: "⚡", color: "#f97316" },
  initial_access:    { label: "Initial Access",     icon: "🚪", color: "#ec4899" },
  exfiltration:      { label: "Exfiltration",       icon: "📤", color: "#14b8a6" },
  defense_evasion:   { label: "Defense Evasion",    icon: "🥷", color: "#64748b" },
  discovery:         { label: "Discovery",           icon: "🔍", color: "#0ea5e9" },
  c2:                { label: "Command & Control",  icon: "📡", color: "#dc2626" },
  impact:            { label: "Impact",              icon: "💥", color: "#991b1b" },
};

const SEVERITY_COLOR = {
  critical: { bg: "#fee2e2", text: "#7f1d1d", dot: "#ef4444", badge: "#fca5a5" },
  high:     { bg: "#fef3c7", text: "#92400e", dot: "#f59e0b", badge: "#fcd34d" },
  medium:   { bg: "#dbeafe", text: "#1e3a5f", dot: "#3b82f6", badge: "#93c5fd" },
  low:      { bg: "#d1fae5", text: "#065f46", dot: "#10b981", badge: "#6ee7b7" },
};

function LIcon({ iconKey, size = 16, color = "currentColor" }) {
  const def = LAUNCH_ICONS[iconKey];
  if (!def) return null;
  return <SvgIcon size={size} color={color} path={def.path} paths={def.paths} />;
}

// ── Step progress bar ──────────────────────────────────────────────────────

function ProgressBar({ current }) {
  return (
    <div style={{
      display: "flex", alignItems: "flex-start", gap: 0,
      marginBottom: "2rem",
      background: "var(--surface-1)",
      border: "1px solid var(--border)",
      borderRadius: 12, padding: "1.1rem 1.5rem",
    }}>
      {STEPS.map((s, i) => {
        const done   = current > s.n;
        const active = current === s.n;
        const accentColor = done ? "#10b981" : active ? "var(--accent)" : "var(--border)";
        return (
          <React.Fragment key={s.n}>
            <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: ".4rem", minWidth: 80 }}>
              <div style={{
                width: 36, height: 36, borderRadius: "50%",
                display: "flex", alignItems: "center", justifyContent: "center",
                fontWeight: 800, fontSize: ".85rem",
                background: done ? "#10b981" : active ? "var(--accent)" : "var(--surface-2)",
                color: (done || active) ? "#fff" : "var(--text-3)",
                border: `2px solid ${accentColor}`,
                transition: "all .25s",
                boxShadow: active ? "0 0 0 4px var(--accent)22" : "none",
              }}>
                {done
                  ? <SvgIcon path="M20 6L9 17l-5-5" size={14} color="#fff" />
                  : <LIcon iconKey={s.iconKey} size={14} color={(done || active) ? "#fff" : "var(--text-3)"} />}
              </div>
              <div style={{ textAlign: "center" }}>
                <div style={{
                  fontSize: ".62rem", fontWeight: 700, textTransform: "uppercase",
                  letterSpacing: ".05em",
                  color: done ? "#10b981" : active ? "var(--accent)" : "var(--text-3)",
                }}>
                  Step {s.n}
                </div>
                <div style={{
                  fontSize: ".75rem", fontWeight: active ? 700 : 500,
                  color: active ? "var(--text-1)" : done ? "var(--text-2)" : "var(--text-3)",
                  whiteSpace: "nowrap",
                }}>
                  {s.label}
                </div>
              </div>
            </div>
            {i < STEPS.length - 1 && (
              <div style={{
                flex: 1, height: 2, marginTop: 18, marginBottom: "auto",
                background: current > s.n ? "#10b981" : "var(--border)",
                transition: "background .3s",
              }} />
            )}
          </React.Fragment>
        );
      })}
    </div>
  );
}

// ── Hypothesis card ────────────────────────────────────────────────────────

function HypothesisCard({ hyp, selected, onSelect }) {
  const cat = CATEGORY_LABELS[hyp.attack_category] || { label: hyp.attack_category, icon: "🔧", color: "#64748b" };
  const sev = SEVERITY_COLOR[hyp.severity_hint] || SEVERITY_COLOR.medium;
  const [hovered, setHovered] = useState(false);
  const active = selected || hovered;

  return (
    <div
      onClick={() => onSelect(hyp)}
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      style={{
        background: selected ? cat.color + "0d" : "var(--bg-card, var(--surface-1))",
        border: `1.5px solid ${selected ? cat.color : active ? cat.color + "66" : "var(--border)"}`,
        borderRadius: 10, padding: "1rem 1.1rem", cursor: "pointer",
        transition: "all .15s",
        boxShadow: selected ? `0 0 0 3px ${cat.color}22` : active ? `0 4px 16px ${cat.color}18` : "none",
        display: "flex", flexDirection: "column", gap: ".5rem",
        position: "relative",
      }}
    >
      {selected && (
        <div style={{
          position: "absolute", top: 8, right: 8,
          width: 22, height: 22, borderRadius: "50%",
          background: cat.color, color: "#fff",
          display: "flex", alignItems: "center", justifyContent: "center",
          fontSize: ".72rem", fontWeight: 700,
        }}>✓</div>
      )}

      <div style={{ display: "flex", alignItems: "flex-start", gap: ".4rem", paddingRight: selected ? "1.5rem" : 0 }}>
        <div style={{
          width: 24, height: 24, borderRadius: 5, flexShrink: 0, marginTop: 1,
          background: cat.color + "18",
          display: "flex", alignItems: "center", justifyContent: "center",
        }}>
          <LIcon iconKey="hypothesis" size={13} color={cat.color} />
        </div>
        <span style={{ fontWeight: 700, fontSize: ".85rem", color: "var(--text-1)", lineHeight: 1.3 }}>
          {hyp.attack_name}
        </span>
      </div>

      <div style={{ display: "flex", gap: ".3rem", flexWrap: "wrap" }}>
        <span style={{
          fontSize: ".64rem", fontWeight: 700, padding: ".1rem .38rem",
          borderRadius: 4, background: cat.color + "18", color: cat.color, fontFamily: "monospace",
        }}>{hyp.mitre_technique_id}</span>
        <span style={{
          fontSize: ".64rem", padding: ".1rem .38rem", borderRadius: 4,
          background: sev.bg, color: sev.text, fontWeight: 700,
        }}>{hyp.severity_hint.toUpperCase()}</span>
      </div>

      <div style={{
        fontSize: ".74rem", color: "var(--text-2)", lineHeight: 1.45,
        display: "-webkit-box", WebkitLineClamp: 2, WebkitBoxOrient: "vertical", overflow: "hidden",
      }}>
        {hyp.description}
      </div>

      <div style={{ display: "flex", gap: ".25rem", flexWrap: "wrap" }}>
        {hyp.observable_types.slice(0, 3).map((t) => (
          <span key={t} style={{
            fontSize: ".6rem", fontWeight: 600, padding: ".07rem .28rem",
            borderRadius: 4, background: "var(--surface-2)", color: "var(--text-2)",
            textTransform: "uppercase", letterSpacing: ".04em",
          }}>{t.replace(/_/g, " ")}</span>
        ))}
        {hyp.observable_types.length > 3 && (
          <span style={{ fontSize: ".6rem", color: "var(--text-3)" }}>
            +{hyp.observable_types.length - 3} more
          </span>
        )}
      </div>
    </div>
  );
}

// ── Operation summary sidebar ──────────────────────────────────────────────

function OperationSummary({ step, selectedClient, selectedHypothesis, jobType, periodDays }) {
  const hyp = selectedHypothesis;
  const cat = hyp ? (CATEGORY_LABELS[hyp.attack_category] || { icon: "🔧", color: "#64748b" }) : null;
  const sev = hyp ? (SEVERITY_COLOR[hyp.severity_hint] || SEVERITY_COLOR.medium) : null;

  const rows = [
    {
      label: "Target client",
      iconKey: "client",
      value: step >= 2
        ? (selectedClient ? selectedClient.name : "Platform-wide")
        : null,
      done: step >= 2,
    },
    {
      label: "Attack pattern",
      iconKey: "hypothesis",
      value: hyp ? hyp.attack_name : null,
      sub: hyp ? `${hyp.mitre_technique_id} · ${hyp.mitre_tactic}` : null,
      badge: hyp ? hyp.severity_hint.toUpperCase() : null,
      badgeStyle: sev ? { background: sev.bg, color: sev.text } : {},
      done: step >= 3,
    },
    {
      label: "Hunt parameters",
      iconKey: "parameters",
      value: step >= 4
        ? `${JOB_TYPE_OPTS.find(o => o.value === jobType)?.label?.split(" —")[0] || jobType} · ${periodDays}d`
        : null,
      done: step >= 4,
    },
  ];

  return (
    <div style={{
      background: "var(--surface-1)", border: "1px solid var(--border)",
      borderRadius: 12, overflow: "hidden", marginBottom: "1rem",
    }}>
      <div style={{
        padding: ".7rem 1rem", background: "var(--surface-2)",
        borderBottom: "1px solid var(--border)",
        fontSize: ".72rem", fontWeight: 700, textTransform: "uppercase",
        letterSpacing: ".06em", color: "var(--text-2)",
        display: "flex", alignItems: "center", gap: ".4rem",
      }}>
        <span>Operation Summary</span>
      </div>

      <div style={{ padding: ".75rem 1rem", display: "flex", flexDirection: "column", gap: ".75rem" }}>
        {rows.map((r, i) => (
          <div key={i} style={{ display: "flex", gap: ".6rem", alignItems: "flex-start" }}>
            <div style={{
              width: 28, height: 28, borderRadius: 7, flexShrink: 0,
              background: r.done ? "#10b98118" : "var(--surface-2)",
              border: `1px solid ${r.done ? "#10b98140" : "var(--border)"}`,
              display: "flex", alignItems: "center", justifyContent: "center",
            }}>
              {r.done
                ? <SvgIcon path="M20 6L9 17l-5-5" size={13} color="#10b981" />
                : <LIcon iconKey={r.iconKey} size={14} color="var(--text-3)" />}
            </div>
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ fontSize: ".68rem", color: "var(--text-3)", fontWeight: 600, textTransform: "uppercase", letterSpacing: ".04em", marginBottom: ".15rem" }}>
                {r.label}
              </div>
              {r.value ? (
                <>
                  <div style={{ fontSize: ".82rem", fontWeight: 700, color: "var(--text-1)", lineHeight: 1.3 }}>
                    {r.value}
                    {r.badge && (
                      <span style={{
                        marginLeft: ".35rem", fontSize: ".6rem", fontWeight: 700,
                        padding: ".08rem .3rem", borderRadius: 999,
                        ...r.badgeStyle,
                      }}>{r.badge}</span>
                    )}
                  </div>
                  {r.sub && <div style={{ fontSize: ".7rem", color: "var(--text-2)", marginTop: ".1rem" }}>{r.sub}</div>}
                </>
              ) : (
                <div style={{ fontSize: ".78rem", color: "var(--text-3)", fontStyle: "italic" }}>Pending…</div>
              )}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

// ── Pipeline preview sidebar ───────────────────────────────────────────────

function PipelinePreview({ hyp, jobType }) {
  const activePhases = jobType === "full_hunt"
    ? PIPELINE_PHASES
    : PIPELINE_PHASES.filter((_, i) => {
        if (jobType === "collection")  return i === 0;
        if (jobType === "nlp")         return i === 1;
        if (jobType === "correlation") return i === 2;
        if (jobType === "report_gen")  return i === 4;
        return true;
      });

  return (
    <div style={{
      background: "var(--surface-1)", border: "1px solid var(--border)",
      borderRadius: 12, overflow: "hidden",
    }}>
      <div style={{
        padding: ".7rem 1rem", background: "var(--surface-2)",
        borderBottom: "1px solid var(--border)",
        fontSize: ".72rem", fontWeight: 700, textTransform: "uppercase",
        letterSpacing: ".06em", color: "var(--text-2)",
      }}>
        Pipeline Preview
      </div>

      <div style={{ padding: ".75rem 1rem" }}>
        {PIPELINE_PHASES.map((phase, i) => {
          const isActive = activePhases.includes(phase);
          return (
            <div key={i} style={{ display: "flex", flexDirection: "column", alignItems: "flex-start" }}>
              <div style={{
                display: "flex", alignItems: "flex-start", gap: ".55rem",
                opacity: isActive ? 1 : 0.35,
                padding: ".5rem .6rem", borderRadius: 8, width: "100%",
                background: isActive ? phase.color + "0d" : "transparent",
                border: isActive ? `1px solid ${phase.color}22` : "1px solid transparent",
              }}>
                <div style={{
                  width: 28, height: 28, borderRadius: 7, flexShrink: 0,
                  background: phase.color + "18",
                  display: "flex", alignItems: "center", justifyContent: "center",
                }}><LIcon iconKey={phase.iconKey} size={15} color={phase.color} /></div>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ fontSize: ".78rem", fontWeight: 700, color: isActive ? "var(--text-1)" : "var(--text-3)" }}>
                    {phase.name}
                  </div>
                  <div style={{ fontSize: ".68rem", color: "var(--text-2)", lineHeight: 1.4, marginTop: ".1rem" }}>
                    {phase.desc}
                  </div>
                  {hyp && isActive && i === 0 && (
                    <div style={{ fontSize: ".65rem", color: phase.color, marginTop: ".2rem", fontWeight: 600 }}>
                      Theme: {hyp.attack_name}
                    </div>
                  )}
                  {hyp && isActive && i === 1 && hyp.observable_types.length > 0 && (
                    <div style={{ fontSize: ".65rem", color: phase.color, marginTop: ".2rem", fontWeight: 600 }}>
                      Focus: {hyp.observable_types.slice(0, 2).join(", ").replace(/_/g, " ")}
                    </div>
                  )}
                  {hyp && isActive && i === 2 && (
                    <div style={{ fontSize: ".65rem", color: phase.color, marginTop: ".2rem", fontWeight: 600 }}>
                      MITRE: {hyp.mitre_technique_id}
                    </div>
                  )}
                </div>
              </div>
              {i < PIPELINE_PHASES.length - 1 && (
                <div style={{
                  width: 2, height: 10, marginLeft: 19,
                  background: isActive && activePhases[activePhases.indexOf(phase) + 1]
                    ? phase.color + "44"
                    : "var(--border)",
                }} />
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ── Confirmed chip (shown above a completed step) ──────────────────────────

function ConfirmedBanner({ iconKey, label, sublabel, onEdit, disabled }) {
  return (
    <div style={{
      display: "flex", alignItems: "center", justifyContent: "space-between",
      padding: ".6rem .9rem", background: "#10b98108",
      border: "1px solid #10b98130", borderRadius: 8,
    }}>
      <div style={{ display: "flex", alignItems: "center", gap: ".6rem" }}>
        <div style={{
          width: 30, height: 30, borderRadius: 7, background: "#10b98115",
          display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0,
        }}>
          <LIcon iconKey={iconKey} size={15} color="#10b981" />
        </div>
        <div>
          <div style={{ fontSize: ".86rem", fontWeight: 700, color: "var(--text-1)" }}>{label}</div>
          {sublabel && <div style={{ fontSize: ".72rem", color: "var(--text-2)" }}>{sublabel}</div>}
        </div>
      </div>
      {!disabled && (
        <button className="portal-button portal-button--secondary portal-button--sm" onClick={onEdit}>
          Edit
        </button>
      )}
    </div>
  );
}

// ── Step wrapper ───────────────────────────────────────────────────────────

function StepCard({ stepNum, current, title, subtitle, children }) {
  const done   = current > stepNum;
  const active = current === stepNum;
  const locked = current < stepNum;

  return (
    <div style={{
      background: "var(--surface-1)",
      border: `1.5px solid ${active ? "var(--accent)44" : done ? "#10b98130" : "var(--border)"}`,
      borderRadius: 12, marginBottom: "1rem",
      opacity: locked ? 0.5 : 1,
      transition: "all .2s",
    }}>
      {/* Step header */}
      <div style={{
        padding: "1rem 1.25rem",
        borderBottom: (active || done) ? "1px solid var(--border)" : "none",
        display: "flex", alignItems: "center", gap: ".75rem",
      }}>
        <div style={{
          width: 34, height: 34, borderRadius: "50%", flexShrink: 0,
          display: "flex", alignItems: "center", justifyContent: "center",
          background: done ? "#10b981" : active ? "var(--accent)" : "var(--surface-2)",
          color: (done || active) ? "#fff" : "var(--text-3)",
          border: `2px solid ${done ? "#10b981" : active ? "var(--accent)" : "var(--border)"}`,
        }}>
          {done
            ? <SvgIcon path="M20 6L9 17l-5-5" size={14} color="#fff" />
            : <LIcon iconKey={STEPS[stepNum - 1]?.iconKey} size={15} color={(done || active) ? "#fff" : "var(--text-3)"} />}
        </div>
        <div>
          <div style={{ fontWeight: 700, fontSize: ".95rem", color: locked ? "var(--text-3)" : "var(--text-1)" }}>
            {title}
          </div>
          {subtitle && (
            <div style={{ fontSize: ".75rem", color: "var(--text-2)", marginTop: ".1rem" }}>{subtitle}</div>
          )}
        </div>
        {locked && (
          <div style={{ marginLeft: "auto", fontSize: ".72rem", color: "var(--text-3)", fontStyle: "italic" }}>
            Complete previous step first
          </div>
        )}
      </div>

      {/* Step content */}
      {(active || done) && (
        <div style={{ padding: "1.25rem" }}>
          {children}
        </div>
      )}
    </div>
  );
}

// ── Main page ──────────────────────────────────────────────────────────────

export default function HuntLaunchPage() {
  const navigate = useNavigate();
  const toast    = useToast();

  const [step, setStep] = useState(1);

  const [clientList,     setClientList]     = useState([]);
  const [allHypotheses,  setAllHypotheses]  = useState([]);
  const [loading,        setLoading]        = useState(true);

  const [selectedClientId,   setSelectedClientId]   = useState("");
  const [selectedHypothesis, setSelectedHypothesis] = useState(null);

  const [catFilter, setCatFilter] = useState("all");
  const [search,    setSearch]    = useState("");

  const [jobType,    setJobType]    = useState("full_hunt");
  const [periodDays, setPeriodDays] = useState("30");

  const [saving,    setSaving]    = useState(false);
  const [saveError, setSaveError] = useState("");

  useEffect(() => {
    Promise.all([clientsApi.list(), hypothesesApi.list()])
      .then(([cr, hr]) => {
        setClientList(cr.data || []);
        setAllHypotheses(hr.data || []);
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  const selectedClient = clientList.find((c) => c.id === selectedClientId) || null;
  const hyp = selectedHypothesis;
  const cat = hyp ? (CATEGORY_LABELS[hyp.attack_category] || { icon: "🔧", color: "#64748b", label: hyp.attack_category }) : null;
  const sev = hyp ? (SEVERITY_COLOR[hyp.severity_hint] || SEVERITY_COLOR.medium) : null;

  const categories = ["all", ...Object.keys(CATEGORY_LABELS).filter(
    (k) => allHypotheses.some((h) => h.attack_category === k)
  )];

  const visibleHypotheses = allHypotheses.filter((h) => {
    if (catFilter !== "all" && h.attack_category !== catFilter) return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      return (
        h.attack_name.toLowerCase().includes(q) ||
        h.mitre_technique_id.toLowerCase().includes(q) ||
        h.description.toLowerCase().includes(q) ||
        (h.search_keywords || []).some((k) => k.toLowerCase().includes(q))
      );
    }
    return true;
  });

  async function handleLaunch() {
    setSaveError("");
    const days = parseInt(periodDays, 10);
    if (periodDays && (isNaN(days) || days < 1 || days > 365)) {
      setSaveError("Period must be between 1 and 365 days.");
      return;
    }
    const payload = { type: jobType };
    if (selectedClientId)   payload.client_id    = selectedClientId;
    if (periodDays)         payload.period_days  = days;
    if (selectedHypothesis) payload.hypothesis_id = selectedHypothesis.id;

    setSaving(true);
    try {
      const r = await hunts.create(payload);
      if (typeof toast === "function") toast("Hunt launched successfully.", "success");
      navigate(`/admin/hunts/${r.data.id}`, { replace: true });
    } catch (err) {
      const detail = err.response?.data?.detail;
      setSaveError(
        Array.isArray(detail)
          ? detail.map((d) => d.msg).join("; ")
          : typeof detail === "string" ? detail : "Failed to launch hunt."
      );
    } finally {
      setSaving(false);
    }
  }

  if (loading) {
    return <AdminLayout><div className="portal-page-grid"><LoadingState /></div></AdminLayout>;
  }

  return (
    <AdminLayout>
      <div className="portal-page-grid">

        {/* ── Page header ─────────────────────────────────────────────── */}
        <PortalPageHeader
          eyebrow="SOC Operations"
          title="Launch Operation"
          subtitle="Define your target, select an attack pattern, configure the collection parameters, then launch the automated threat hunt pipeline."
          actions={
            <button className="portal-button portal-button--secondary" onClick={() => navigate("/admin/hunts")}>
              All hunts
            </button>
          }
        />

        {/* ── Progress bar ─────────────────────────────────────────────── */}
        <ProgressBar current={step} />

        {/* ── Two-column layout ────────────────────────────────────────── */}
        <div style={{ display: "flex", gap: "1.5rem", alignItems: "flex-start" }}>

          {/* ── LEFT: Steps ──────────────────────────────────────────── */}
          <div style={{ flex: "1 1 0", minWidth: 0 }}>

            {/* ── STEP 1: Target client ──────────────────────────────── */}
            <StepCard
              stepNum={1} current={step}
              title="Who are we hunting for?"
              subtitle="Select the client environment to investigate, or run a platform-wide hunt."
            >
              {step === 1 ? (
                <>
                  <div style={{
                    padding: ".75rem 1rem", borderRadius: 8, marginBottom: "1.25rem",
                    background: "var(--surface-2)", border: "1px solid var(--border)",
                    fontSize: ".8rem", color: "var(--text-2)", lineHeight: 1.6,
                  }}>
                    <strong style={{ color: "var(--text-1)" }}>Why this matters: </strong>
                    Scoping the hunt to a specific client focuses collection and correlation on that
                    client's logs, connectors, and environment — reducing noise and improving detection accuracy.
                    Leave blank to run a platform-wide hunt across all environments.
                  </div>

                  <FormField label="Client" hint="Select the client whose environment this hunt will investigate.">
                    <FormSelect
                      value={selectedClientId}
                      onChange={setSelectedClientId}
                      options={[
                        { value: "", label: "— Platform-wide (all environments) —" },
                        ...clientList.map((c) => ({ value: c.id, label: c.name })),
                      ]}
                    />
                  </FormField>

                  {selectedClient && (
                    <div style={{
                      display: "flex", alignItems: "center", gap: ".75rem",
                      padding: ".75rem 1rem", borderRadius: 8, marginTop: ".75rem",
                      background: "var(--accent)08", border: "1px solid var(--accent)22",
                    }}>
                      <div style={{
                        width: 38, height: 38, borderRadius: 10,
                        background: "var(--accent)18", color: "var(--accent)",
                        display: "flex", alignItems: "center", justifyContent: "center",
                        fontWeight: 800, fontSize: "1.1rem", flexShrink: 0,
                      }}>
                        {selectedClient.name.charAt(0).toUpperCase()}
                      </div>
                      <div>
                        <div style={{ fontWeight: 700, fontSize: ".9rem", color: "var(--text-1)" }}>
                          {selectedClient.name}
                        </div>
                        <div style={{ fontSize: ".74rem", color: "var(--text-2)" }}>
                          Hunt will target this client's connected data sources and logs.
                        </div>
                      </div>
                    </div>
                  )}

                  <div style={{ marginTop: "1.25rem" }}>
                    <button
                      className="portal-button portal-button--primary"
                      onClick={() => setStep(2)}
                    >
                      {selectedClientId
                        ? `Continue — Hunting for ${selectedClient?.name}`
                        : "Continue — Platform-wide hunt"}
                      {" →"}
                    </button>
                  </div>
                </>
              ) : (
                <ConfirmedBanner
                  iconKey="client"
                  label={selectedClient ? selectedClient.name : "Platform-wide hunt"}
                  sublabel={selectedClient ? "Environment scope confirmed" : "No client scope — all environments"}
                  onEdit={() => { setStep(1); setSelectedHypothesis(null); }}
                  disabled={saving}
                />
              )}
            </StepCard>

            {/* ── STEP 2: Threat hypothesis ─────────────────────────── */}
            <StepCard
              stepNum={2} current={step}
              title="What attack are we investigating?"
              subtitle="Pick a threat hypothesis — a structured attack pattern aligned to MITRE ATT&CK."
            >
              {step === 2 ? (
                <>
                  <div style={{
                    padding: ".75rem 1rem", borderRadius: 8, marginBottom: "1.25rem",
                    background: "var(--surface-2)", border: "1px solid var(--border)",
                    fontSize: ".8rem", color: "var(--text-2)", lineHeight: 1.6,
                  }}>
                    <strong style={{ color: "var(--text-1)" }}>Why this matters: </strong>
                    Each pattern defines the attack type, MITRE technique, observable data types, and search
                    keywords. This tells the AI pipeline exactly what to collect, what IoCs to extract,
                    and how to map findings to the ATT&CK framework.
                  </div>

                  {/* Search + filters */}
                  <div style={{ display: "flex", gap: ".6rem", flexWrap: "wrap", alignItems: "center", marginBottom: ".85rem" }}>
                    <input
                      type="text"
                      className="portal-input"
                      placeholder="Search by attack name, MITRE ID, or keyword…"
                      value={search}
                      onChange={(e) => setSearch(e.target.value)}
                      style={{ flex: "1 1 220px", minWidth: 180 }}
                    />
                  </div>

                  {/* Category pills */}
                  <div style={{ display: "flex", gap: ".35rem", flexWrap: "wrap", marginBottom: "1rem" }}>
                    {categories.map((c) => {
                      const def = CATEGORY_LABELS[c] || {};
                      const active = catFilter === c;
                      return (
                        <button
                          key={c}
                          onClick={() => setCatFilter(c)}
                          style={{
                            padding: ".28rem .7rem", borderRadius: 999, cursor: "pointer",
                            border: `1.5px solid ${active ? (def.color || "var(--accent)") : "var(--border)"}`,
                            background: active ? ((def.color || "var(--accent)") + "18") : "transparent",
                            color: active ? (def.color || "var(--accent)") : "var(--text-2)",
                            fontWeight: active ? 700 : 500, fontSize: ".75rem", transition: "all .12s",
                          }}
                        >
                          {c === "all" ? "All patterns" : `${def.icon || ""} ${def.label || c}`}
                        </button>
                      );
                    })}
                  </div>

                  <div style={{ fontSize: ".74rem", color: "var(--text-2)", marginBottom: ".7rem" }}>
                    {visibleHypotheses.length} attack pattern{visibleHypotheses.length !== 1 ? "s" : ""} available — click a card to select
                  </div>

                  {visibleHypotheses.length === 0 ? (
                    <div style={{ textAlign: "center", padding: "2.5rem", color: "var(--text-2)", fontSize: ".88rem" }}>
                      No patterns match your search.
                    </div>
                  ) : (
                    <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(250px, 1fr))", gap: ".65rem" }}>
                      {visibleHypotheses.map((h) => (
                        <HypothesisCard
                          key={h.id} hyp={h}
                          selected={selectedHypothesis?.id === h.id}
                          onSelect={(h) => { setSelectedHypothesis(h); setStep(3); }}
                        />
                      ))}
                    </div>
                  )}

                  <div style={{
                    marginTop: "1.25rem", paddingTop: "1rem",
                    borderTop: "1px solid var(--border)",
                    display: "flex", alignItems: "center", justifyContent: "space-between",
                  }}>
                    <span style={{ fontSize: ".78rem", color: "var(--text-2)" }}>
                      Don't see the right pattern?
                    </span>
                    <button
                      className="portal-button portal-button--secondary portal-button--sm"
                      onClick={() => navigate("/admin/hunts/hypotheses/new")}
                    >
                      + Create custom pattern
                    </button>
                  </div>
                </>
              ) : step > 2 && hyp ? (
                <ConfirmedBanner
                  iconKey="hypothesis"
                  label={hyp.attack_name}
                  sublabel={`${hyp.mitre_technique_id} · ${hyp.mitre_tactic} · ${hyp.severity_hint.toUpperCase()}`}
                  onEdit={() => { setStep(2); setSelectedHypothesis(null); }}
                  disabled={saving}
                />
              ) : null}
            </StepCard>

            {/* ── STEP 3: Hunt parameters ────────────────────────────── */}
            <StepCard
              stepNum={3} current={step}
              title="Configure collection parameters"
              subtitle="Set the hunt scope — which pipeline phases to run and how far back to look."
            >
              {step === 3 ? (
                <>
                  <div style={{
                    padding: ".75rem 1rem", borderRadius: 8, marginBottom: "1.25rem",
                    background: "var(--surface-2)", border: "1px solid var(--border)",
                    fontSize: ".8rem", color: "var(--text-2)", lineHeight: 1.6,
                  }}>
                    <strong style={{ color: "var(--text-1)" }}>Why this matters: </strong>
                    The hunt type controls which pipeline phases run. <strong style={{ color: "var(--text-1)" }}>Full hunt</strong> runs
                    all 5 phases (CTI collection → AI/NLP → correlation → enrichment → report) and is recommended.
                    The period defines how many days of historical logs to correlate against.
                  </div>

                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "1rem", marginBottom: "1.25rem" }}>
                    <FormField
                      label="Hunt type"
                      hint="Full hunt runs the complete pipeline — recommended for most operations."
                    >
                      <FormSelect value={jobType} onChange={setJobType} options={JOB_TYPE_OPTS} />
                    </FormField>

                    <FormField
                      label="Time period (days)"
                      hint="How many days of historical data to include. 1–365."
                    >
                      <FormInput
                        type="number"
                        value={periodDays}
                        onChange={setPeriodDays}
                        placeholder="30"
                      />
                    </FormField>
                  </div>

                  {/* CTI sources info */}
                  <div style={{
                    padding: ".85rem 1rem", borderRadius: 8, marginBottom: "1.25rem",
                    background: "#0ea5e908", border: "1px solid #0ea5e922",
                  }}>
                    <div style={{ fontSize: ".75rem", fontWeight: 700, color: "#0ea5e9", marginBottom: ".5rem", display: "flex", alignItems: "center", gap: ".35rem" }}>
                      <LIcon iconKey="collection" size={13} color="#0ea5e9" /> CTI Sources that will be queried
                    </div>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: ".35rem" }}>
                      {["RSS feeds", "Security blogs", "OSINT platforms", "Threat intel feeds", "Public CVE databases", "Dark web monitors"].map((s) => (
                        <span key={s} style={{
                          fontSize: ".68rem", fontWeight: 600, padding: ".12rem .4rem",
                          borderRadius: 4, background: "#0ea5e918", color: "#0ea5e9",
                        }}>{s}</span>
                      ))}
                    </div>
                  </div>

                  {hyp && (
                    <div style={{
                      padding: ".85rem 1rem", borderRadius: 8, marginBottom: "1.25rem",
                      background: "#8b5cf608", border: "1px solid #8b5cf622",
                    }}>
                      <div style={{ fontSize: ".75rem", fontWeight: 700, color: "#8b5cf6", marginBottom: ".5rem", display: "flex", alignItems: "center", gap: ".35rem" }}>
                        <LIcon iconKey="nlp" size={13} color="#8b5cf6" /> AI will focus on these observables for {hyp.attack_name}
                      </div>
                      <div style={{ display: "flex", flexWrap: "wrap", gap: ".35rem" }}>
                        {(hyp.observable_types || []).map((t) => (
                          <span key={t} style={{
                            fontSize: ".68rem", fontWeight: 600, padding: ".12rem .4rem",
                            borderRadius: 4, background: "#8b5cf618", color: "#8b5cf6",
                            textTransform: "uppercase", letterSpacing: ".03em",
                          }}>{t.replace(/_/g, " ")}</span>
                        ))}
                      </div>
                      {(hyp.search_keywords || []).length > 0 && (
                        <div style={{ fontSize: ".7rem", color: "var(--text-2)", marginTop: ".5rem" }}>
                          Keywords: {hyp.search_keywords.slice(0, 6).join(", ")}
                          {hyp.search_keywords.length > 6 ? ` +${hyp.search_keywords.length - 6} more` : ""}
                        </div>
                      )}
                    </div>
                  )}

                  <button
                    className="portal-button portal-button--primary"
                    onClick={() => setStep(4)}
                  >
                    Continue — Review & Launch →
                  </button>
                </>
              ) : step > 3 ? (
                <ConfirmedBanner
                  iconKey="parameters"
                  label={JOB_TYPE_OPTS.find(o => o.value === jobType)?.label?.split(" —")[0] || jobType}
                  sublabel={`${periodDays} days of historical data`}
                  onEdit={() => setStep(3)}
                  disabled={saving}
                />
              ) : null}
            </StepCard>

            {/* ── STEP 4: Review & Launch ────────────────────────────── */}
            <StepCard
              stepNum={4} current={step}
              title="Review & launch the operation"
              subtitle="Confirm all parameters and launch the automated threat hunt pipeline."
            >
              {step === 4 && hyp && (
                <>
                  {/* Full operation summary */}
                  <div style={{
                    background: sev.bg, border: `1px solid ${sev.text}22`,
                    borderRadius: 10, padding: "1.1rem 1.25rem", marginBottom: "1.5rem",
                  }}>
                    <div style={{ fontSize: ".68rem", fontWeight: 700, textTransform: "uppercase", letterSpacing: ".07em", color: sev.text, opacity: .6, marginBottom: ".6rem" }}>
                      Operation brief
                    </div>
                    <div style={{ display: "flex", alignItems: "center", gap: ".55rem", marginBottom: ".4rem" }}>
                      <div style={{
                        width: 30, height: 30, borderRadius: 7,
                        background: sev.text + "18",
                        display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0,
                      }}>
                        <LIcon iconKey="hypothesis" size={15} color={sev.text} />
                      </div>
                      <span style={{ fontWeight: 800, fontSize: "1rem", color: sev.text }}>{hyp.attack_name}</span>
                      <span style={{
                        marginLeft: "auto", fontSize: ".65rem", fontWeight: 700,
                        padding: ".12rem .45rem", borderRadius: 999,
                        background: sev.text + "22", color: sev.text,
                      }}>{hyp.severity_hint.toUpperCase()}</span>
                    </div>
                    <div style={{ fontSize: ".8rem", color: sev.text, opacity: .85, lineHeight: 1.55, marginBottom: ".75rem" }}>
                      {hyp.description}
                    </div>
                    <div style={{ display: "flex", gap: ".4rem", flexWrap: "wrap", marginBottom: ".6rem" }}>
                      <span style={{
                        fontSize: ".65rem", fontWeight: 700, padding: ".1rem .4rem",
                        borderRadius: 4, background: sev.text + "18", color: sev.text, fontFamily: "monospace",
                      }}>{hyp.mitre_technique_id}</span>
                      <span style={{
                        fontSize: ".65rem", padding: ".1rem .4rem",
                        borderRadius: 4, background: sev.text + "12", color: sev.text,
                      }}>{hyp.mitre_tactic}</span>
                    </div>
                    <div style={{
                      paddingTop: ".6rem", borderTop: `1px solid ${sev.text}18`,
                      display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: ".5rem",
                    }}>
                      {[
                        { k: "Target", v: selectedClient ? selectedClient.name : "Platform-wide" },
                        { k: "Hunt type", v: JOB_TYPE_OPTS.find(o => o.value === jobType)?.label?.split(" —")[0] },
                        { k: "Period", v: `${periodDays} days` },
                      ].map(({ k, v }) => (
                        <div key={k}>
                          <div style={{ fontSize: ".62rem", color: sev.text, opacity: .6, textTransform: "uppercase", letterSpacing: ".05em" }}>{k}</div>
                          <div style={{ fontSize: ".78rem", fontWeight: 700, color: sev.text }}>{v}</div>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Pipeline visualization */}
                  <div style={{ marginBottom: "1.5rem" }}>
                    <div style={{ fontSize: ".75rem", fontWeight: 700, color: "var(--text-2)", textTransform: "uppercase", letterSpacing: ".06em", marginBottom: ".75rem" }}>
                      Pipeline that will run
                    </div>
                    <div style={{ display: "flex", alignItems: "stretch", gap: 0, overflowX: "auto", paddingBottom: ".25rem" }}>
                      {PIPELINE_PHASES.map((phase, i) => (
                        <React.Fragment key={i}>
                          <div style={{
                            flex: "1 1 0", minWidth: 120,
                            background: phase.color + "0d",
                            border: `1.5px solid ${phase.color}30`,
                            borderRadius: 8, padding: ".75rem .8rem",
                            display: "flex", flexDirection: "column", gap: ".35rem",
                          }}>
                            <div style={{
                              width: 28, height: 28, borderRadius: 6,
                              background: phase.color + "18",
                              display: "flex", alignItems: "center", justifyContent: "center",
                            }}>
                              <LIcon iconKey={phase.iconKey} size={15} color={phase.color} />
                            </div>
                            <div style={{ fontSize: ".75rem", fontWeight: 700, color: "var(--text-1)" }}>
                              {phase.name}
                            </div>
                            <div style={{ fontSize: ".67rem", color: "var(--text-2)", lineHeight: 1.4 }}>
                              {phase.desc}
                            </div>
                            <div style={{ marginTop: "auto", fontSize: ".62rem", color: phase.color, fontWeight: 600, lineHeight: 1.4 }}>
                              {i === 0 && `Theme: ${hyp.attack_name.substring(0, 20)}…`}
                              {i === 1 && hyp.observable_types.slice(0,2).map(t => t.replace(/_/g," ")).join(", ")}
                              {i === 2 && `MITRE: ${hyp.mitre_technique_id}`}
                              {i === 3 && "Threat context & scoring"}
                              {i === 4 && "ATT&CK-mapped report"}
                            </div>
                          </div>
                          {i < PIPELINE_PHASES.length - 1 && (
                            <div style={{
                              display: "flex", alignItems: "center", padding: "0 .2rem",
                              color: "var(--text-3)", fontSize: ".9rem", flexShrink: 0,
                            }}>→</div>
                          )}
                        </React.Fragment>
                      ))}
                    </div>
                  </div>

                  {saveError && (
                    <div className="login-error" style={{ marginBottom: "1rem" }}>{saveError}</div>
                  )}

                  {/* Launch button */}
                  <div style={{
                    padding: "1.25rem", borderRadius: 10,
                    background: "var(--surface-2)", border: "1px solid var(--border)",
                    display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "1rem",
                  }}>
                    <div>
                      <div style={{ fontWeight: 700, fontSize: ".9rem", color: "var(--text-1)", marginBottom: ".2rem" }}>
                        Ready to launch
                      </div>
                      <div style={{ fontSize: ".76rem", color: "var(--text-2)" }}>
                        The pipeline will start immediately and run in the background. You can monitor progress in the hunt detail page.
                      </div>
                    </div>
                    <div style={{ display: "flex", gap: ".75rem" }}>
                      <button
                        className="portal-button portal-button--secondary"
                        onClick={() => setStep(3)}
                        disabled={saving}
                      >
                        ← Back
                      </button>
                      <button
                        className="portal-button portal-button--primary"
                        onClick={handleLaunch}
                        disabled={saving}
                        style={{ padding: ".65rem 2rem", fontSize: ".95rem", fontWeight: 700 }}
                      >
                        {saving ? "Launching…" : (
                          <span style={{ display: "flex", alignItems: "center", gap: ".5rem" }}>
                            <LIcon iconKey="launch" size={15} color="#fff" />
                            Launch Hunt
                          </span>
                        )}
                      </button>
                    </div>
                  </div>
                </>
              )}
            </StepCard>
          </div>

          {/* ── RIGHT: Sidebar ───────────────────────────────────────── */}
          <div style={{ width: 260, flexShrink: 0, position: "sticky", top: "1.5rem" }}>
            <OperationSummary
              step={step}
              selectedClient={selectedClient}
              selectedHypothesis={selectedHypothesis}
              jobType={jobType}
              periodDays={periodDays}
            />
            <PipelinePreview hyp={selectedHypothesis} jobType={jobType} />
          </div>
        </div>
      </div>
    </AdminLayout>
  );
}
