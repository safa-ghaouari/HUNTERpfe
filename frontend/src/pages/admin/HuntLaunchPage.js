import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import AdminLayout from "../../components/layouts/AdminLayout";
import {
  FormField, FormInput, FormSelect, Icon, LoadingState,
  PortalPageHeader, useToast,
} from "../../components/PortalShell";
import { hunts } from "../../api/huntsApi";
import { clients as clientsApi } from "../../api/clientsApi";
import { hypotheses as hypothesesApi } from "../../api/hypothesisApi";
import { integrations } from "../../api/integrationsApi";
import { SEVERITY_PALETTE } from "../../utils/badgeUtils";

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
  { n: 2, key: "connector",  label: "Data Source",       iconKey: "collection" },
  { n: 3, key: "hypothesis", label: "Threat Hypothesis", iconKey: "hypothesis" },
  { n: 4, key: "parameters", label: "Hunt Parameters",   iconKey: "parameters" },
  { n: 5, key: "launch",     label: "Review & Launch",   iconKey: "launch"     },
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
  { value: "full_hunt", label: "Full hunt — all 5 phases (recommended)" },
];

const CATEGORY_LABELS = {
  brute_force:       { label: "Brute Force",       color: "#f59e0b" },
  credential_access: { label: "Credential Access",  color: "#ef4444" },
  lateral_movement:  { label: "Lateral Movement",   color: "#8b5cf6" },
  persistence:       { label: "Persistence",        color: "#6366f1" },
  execution:         { label: "Execution",           color: "#f97316" },
  initial_access:    { label: "Initial Access",     color: "#ec4899" },
  exfiltration:      { label: "Exfiltration",       color: "#14b8a6" },
  defense_evasion:   { label: "Defense Evasion",    color: "#64748b" },
  discovery:         { label: "Discovery",           color: "#0ea5e9" },
  c2:                { label: "Command & Control",  color: "#dc2626" },
  impact:            { label: "Impact",              color: "#991b1b" },
};

const SEVERITY_COLOR = SEVERITY_PALETTE;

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
            <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: ".4rem", minWidth: 70 }}>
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
                  fontSize: ".72rem", fontWeight: active ? 700 : 500,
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
  const cat = CATEGORY_LABELS[hyp.attack_category] || { label: hyp.attack_category, color: "#64748b" };
  const sev = SEVERITY_COLOR[hyp.severity_hint] || SEVERITY_COLOR.info;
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
          border: `1px solid ${sev.border}`,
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

function OperationSummary({ step, selectedClient, selectedPlatform, selectedHypothesis, selectedHypCount, jobType, periodDays }) {
  const hyp = selectedHypothesis;
  const sev = hyp ? (SEVERITY_COLOR[hyp.severity_hint] || SEVERITY_COLOR.info) : null;
  const multi = selectedHypCount > 1;

  const rows = [
    {
      label: "Target client",
      iconKey: "client",
      value: step >= 2 ? (selectedClient ? selectedClient.name : "Platform-wide") : null,
      done: step >= 2,
    },
    {
      label: "Data source",
      iconKey: "collection",
      value: step >= 3 ? (selectedPlatform || "All CTI sources") : null,
      done: step >= 3,
    },
    {
      label: "Attack pattern",
      iconKey: "hypothesis",
      value: multi ? `${selectedHypCount} patterns` : (hyp ? hyp.attack_name : null),
      sub: multi ? null : (hyp ? `${hyp.mitre_technique_id} · ${hyp.mitre_tactic}` : null),
      badge: multi ? `×${selectedHypCount}` : (hyp ? hyp.severity_hint.toUpperCase() : null),
      badgeStyle: multi
        ? { background: "rgba(77,148,255,0.08)", color: "#4d94ff", border: "1px solid rgba(77,148,255,0.42)" }
        : (sev ? { background: sev.bg, color: sev.text, border: `1px solid ${sev.border}` } : {}),
      done: step >= 4,
    },
    {
      label: "Hunt parameters",
      iconKey: "parameters",
      value: step >= 5
        ? `${JOB_TYPE_OPTS.find(o => o.value === jobType)?.label?.split(" —")[0] || jobType} · ${periodDays}d`
        : null,
      done: step >= 5,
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

// ── Integration status indicator ───────────────────────────────────────────

function IntegrationStatusDot({ status }) {
  const color = status === "ok" ? "#10b981" : status === "error" ? "#ef4444" : "#94a3b8";
  const label = status === "ok" ? "Connected" : status === "error" ? "Error" : "Unknown";
  return (
    <span style={{
      display: "inline-flex", alignItems: "center", gap: ".3rem",
      fontSize: ".65rem", fontWeight: 700,
      padding: ".1rem .45rem", borderRadius: 999,
      background: color + "18", color, border: `1px solid ${color}44`,
    }}>
      <span style={{ width: 5, height: 5, borderRadius: "50%", background: color, flexShrink: 0 }} />
      {label}
    </span>
  );
}

// ── Extract target labels (keyed to hypothesis.observable_types) ───────────
const EXTRACT_TYPE_LABELS = {
  ip:       "IP Addresses",
  domain:   "Domains",
  url:      "URLs",
  hash:     "File Hashes (MD5 / SHA1 / SHA256)",
  filename: "File Names / Paths",
  email:    "Email Addresses",
  cve:      "CVEs",
  mutex:    "Mutexes",
  authentication_logs: "Authentication Log Indicators",
  network_connections: "Network Connection Indicators",
  dns_queries: "DNS Query Indicators",
  process_execution: "Process Execution Indicators",
  file_system: "File System Indicators",
  registry: "Registry Indicators",
  email_headers: "Email Header Indicators",
  http_traffic: "HTTP Traffic Indicators",
  endpoint_alerts: "Endpoint Alert Indicators",
  vulnerability_scan: "Vulnerability Scan Indicators",
};

function MultiSelectDropdown({ options, selected, onChange, placeholder = "Nothing selected" }) {
  const [open, setOpen] = useState(false);
  const ref = React.useRef(null);

  useEffect(() => {
    function onDocClick(e) {
      if (ref.current && !ref.current.contains(e.target)) setOpen(false);
    }
    if (open) document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, [open]);

  const allSelected = options.length > 0 && options.every(o => selected.has(o.value));
  const someSelected = selected.size > 0 && !allSelected;

  function toggle(value) {
    const next = new Set(selected);
    next.has(value) ? next.delete(value) : next.add(value);
    onChange(next);
  }

  function toggleAll() {
    if (allSelected) onChange(new Set());
    else onChange(new Set(options.map(o => o.value)));
  }

  const summary = allSelected
    ? `All ${options.length} selected`
    : selected.size === 0
      ? placeholder
      : selected.size === 1
        ? options.find(o => o.value === [...selected][0])?.label || "1 selected"
        : `${selected.size} of ${options.length} selected`;

  return (
    <div ref={ref} style={{ position: "relative" }}>
      <button
        type="button"
        onClick={() => setOpen(o => !o)}
        style={{
          width: "100%", padding: ".55rem .85rem", borderRadius: 6,
          background: "var(--bg-input)", border: "1px solid var(--border-md)",
          color: selected.size === 0 ? "var(--text-3)" : "var(--text-1)",
          fontSize: ".85rem", textAlign: "left", cursor: "pointer",
          display: "flex", alignItems: "center", justifyContent: "space-between",
        }}
      >
        <span>{summary}</span>
        <span style={{ color: "var(--text-3)", fontSize: ".7rem" }}>{open ? "▲" : "▼"}</span>
      </button>
      {open && (
        <div style={{
          position: "absolute", top: "calc(100% + 4px)", left: 0, right: 0, zIndex: 50,
          background: "var(--bg-card)", border: "1px solid var(--border-md)",
          borderRadius: 8, boxShadow: "0 8px 24px rgba(0,0,0,0.4)",
          maxHeight: 280, overflowY: "auto",
        }}>
          {options.length === 0 ? (
            <div style={{ padding: ".7rem .85rem", fontSize: ".82rem", color: "var(--text-3)" }}>
              No options available — pick a hypothesis first.
            </div>
          ) : (
            <>
              <button
                type="button"
                onClick={toggleAll}
                style={{
                  width: "100%", display: "flex", alignItems: "center", gap: ".55rem",
                  padding: ".55rem .85rem", background: "transparent", border: "none",
                  borderBottom: "1px solid var(--border)", cursor: "pointer",
                  color: "var(--text-1)", fontSize: ".82rem", fontWeight: 700, textAlign: "left",
                }}
              >
                <span style={{
                  width: 14, height: 14, borderRadius: 3,
                  border: `1.5px solid ${allSelected ? "var(--accent)" : "var(--border-md)"}`,
                  background: allSelected ? "var(--accent)" : someSelected ? "var(--accent)" : "transparent",
                  display: "flex", alignItems: "center", justifyContent: "center",
                  color: "#fff", fontSize: ".7rem",
                }}>
                  {allSelected ? "✓" : someSelected ? "–" : ""}
                </span>
                Select all
              </button>
              {options.map(opt => {
                const isSel = selected.has(opt.value);
                return (
                  <button
                    key={opt.value} type="button" onClick={() => toggle(opt.value)}
                    style={{
                      width: "100%", display: "flex", alignItems: "center", gap: ".55rem",
                      padding: ".5rem .85rem", background: "transparent", border: "none",
                      cursor: "pointer", color: "var(--text-1)", fontSize: ".82rem", textAlign: "left",
                    }}
                    onMouseEnter={e => e.currentTarget.style.background = "var(--surface-2)"}
                    onMouseLeave={e => e.currentTarget.style.background = "transparent"}
                  >
                    <span style={{
                      width: 14, height: 14, borderRadius: 3,
                      border: `1.5px solid ${isSel ? "var(--accent)" : "var(--border-md)"}`,
                      background: isSel ? "var(--accent)" : "transparent",
                      display: "flex", alignItems: "center", justifyContent: "center",
                      color: "#fff", fontSize: ".7rem",
                    }}>
                      {isSel ? "✓" : ""}
                    </span>
                    {opt.label}
                  </button>
                );
              })}
            </>
          )}
        </div>
      )}
    </div>
  );
}

function Step4CollectionParams({
  periodDays, setPeriodDays,
  extractTargets, setExtractTargets,
  selectedHypArr,
  onContinue,
}) {
  // Build the dropdown options from the union of selected hypotheses' observable_types
  const availableTypes = [...new Set(
    selectedHypArr.flatMap(h => h.observable_types || [])
  )];
  const extractOptions = availableTypes.map(t => ({
    value: t,
    label: EXTRACT_TYPE_LABELS[t] || t,
  }));

  return (
    <>
      <div style={{ marginBottom: "1.25rem" }}>
        <FormField label="Time period (days)" hint="1–365 days of historical data.">
          <FormInput type="number" value={periodDays} onChange={setPeriodDays} placeholder="30" />
        </FormField>
      </div>

      <div style={{ marginBottom: "1.5rem" }}>
        <div style={{ fontSize: ".82rem", fontWeight: 700, color: "var(--text-1)", marginBottom: ".25rem" }}>
          What to extract
        </div>
        <div style={{ fontSize: ".72rem", color: "var(--text-2)", marginBottom: ".6rem" }}>
          Choose which IOC types to extract from articles, OTX, and other CTI sources.
          {extractOptions.length > 0 && ` Suggestions are based on the ${selectedHypArr.length === 1 ? "selected hypothesis" : `${selectedHypArr.length} selected hypotheses`}.`}
        </div>
        <MultiSelectDropdown
          options={extractOptions}
          selected={extractTargets}
          onChange={setExtractTargets}
          placeholder="Nothing selected — extract all types"
        />
      </div>

      <button className="portal-button portal-button--primary" onClick={onContinue}>
        Continue — Review & Launch →
      </button>
    </>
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

  const [selectedClientId,    setSelectedClientId]   = useState("");
  const [selectedHypotheses,  setSelectedHypotheses] = useState(new Set());

  // Step 2 — connector
  const [clientIntegrations,  setClientIntegrations]  = useState([]);
  const [loadingIntegrations, setLoadingIntegrations] = useState(false);
  const [selectedPlatform,    setSelectedPlatform]    = useState("");

  const [catFilter, setCatFilter] = useState("all");
  const [search,    setSearch]    = useState("");

  const [jobType,    setJobType]    = useState("full_hunt");
  const [periodDays, setPeriodDays] = useState("30");

  const [extractTargets, setExtractTargets] = useState(new Set());

  const [saving,         setSaving]         = useState(false);
  const [saveError,      setSaveError]      = useState("");
  const [confirmVisible, setConfirmVisible] = useState(false);

  useEffect(() => {
    Promise.all([clientsApi.list(), hypothesesApi.list()])
      .then(([cr, hr]) => {
        setClientList(cr.data || []);
        setAllHypotheses(hr.data || []);
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  // Fetch integrations when client changes
  useEffect(() => {
    if (!selectedClientId) {
      setClientIntegrations([]);
      setSelectedPlatform("");
      return;
    }
    setLoadingIntegrations(true);
    integrations.listForClient(selectedClientId)
      .then((r) => {
        const configured = (r.data || []).filter((e) => e.configured);
        setClientIntegrations(configured);
      })
      .catch(() => setClientIntegrations([]))
      .finally(() => setLoadingIntegrations(false));
  }, [selectedClientId]);

  const selectedClient  = clientList.find((c) => c.id === selectedClientId) || null;
  const selectedHypArr  = allHypotheses.filter((h) => selectedHypotheses.has(h.id));
  const hyp = selectedHypArr[0] || null;

  function toggleHyp(id) {
    setSelectedHypotheses((prev) => {
      const next = new Set(prev);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });
  }

  function selectVisibleHypotheses() {
    setSelectedHypotheses((prev) => {
      const next = new Set(prev);
      visibleHypotheses.forEach((h) => next.add(h.id));
      return next;
    });
  }

  function selectAllHypotheses() {
    setSelectedHypotheses(new Set(allHypotheses.map((h) => h.id)));
  }

  // When hypothesis selection changes, drop extract targets that are no longer
  // in the union of available observable_types
  useEffect(() => {
    const available = new Set(selectedHypArr.flatMap(h => h.observable_types || []));
    setExtractTargets(prev => {
      const next = new Set([...prev].filter(t => available.has(t)));
      return next.size === prev.size ? prev : next;
    });
  }, [selectedHypotheses, allHypotheses]);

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

  function requestLaunch() {
    setSaveError("");
    const days = parseInt(periodDays, 10);
    if (periodDays && (isNaN(days) || days < 1 || days > 365)) {
      setSaveError("Period must be between 1 and 365 days.");
      return;
    }
    if (selectedHypArr.length > 1) {
      setConfirmVisible(true);
      return;
    }
    doLaunch();
  }

  async function doLaunch() {
    setConfirmVisible(false);
    setSaveError("");
    const days = parseInt(periodDays, 10);
    setSaving(true);
    try {
      const payload = { type: jobType };
      if (selectedClientId)          payload.client_id        = selectedClientId;
      if (periodDays)                payload.period_days      = days;
      if (selectedPlatform)          payload.platform         = selectedPlatform;
      if (extractTargets.size > 0)   payload.params           = { ...(payload.params || {}), extract_targets: [...extractTargets] };

      // ONE merged hunt per launch — backend resolves hypothesis_ids by union
      if (selectedHypArr.length === 1) {
        payload.hypothesis_id = selectedHypArr[0].id;
      } else {
        payload.hypothesis_ids = selectedHypArr.map((h) => h.id);
      }

      const r = await hunts.create(payload);
      setSaving(false);
      const msg = selectedHypArr.length === 1
        ? "Hunt launched successfully."
        : `Combined hunt launched, covering ${selectedHypArr.length} attack patterns.`;
      if (typeof toast === "function") toast(msg, "success");
      navigate(`/admin/hunts/${r.data.id}`, { replace: true });
    } catch (err) {
      setSaving(false);
      const detail = err?.response?.data?.detail || err?.message || "Unknown error";
      setSaveError(`Failed to launch hunt: ${detail}`);
    }
  }

  // keep old name so existing call-sites still work
  const handleLaunch = requestLaunch;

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
          subtitle="Define your target, select a data source and attack pattern, configure the collection parameters, then launch the automated threat hunt pipeline."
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
                  onEdit={() => { setStep(1); setSelectedHypotheses(new Set()); setSelectedPlatform(""); }}
                  disabled={saving}
                />
              )}
            </StepCard>

            {/* ── STEP 2: Data source / connector ───────────────────── */}
            <StepCard
              stepNum={2} current={step}
              title="Which data source should we pull from?"
              subtitle="Choose a configured connector from this client's integrations."
            >
              {step === 2 ? (
                <>
                  {loadingIntegrations ? (
                    <div style={{ padding: "1.5rem", textAlign: "center", color: "var(--text-3)", fontSize: ".85rem" }}>
                      Loading integrations…
                    </div>
                  ) : !selectedClientId ? (
                    <div style={{
                      padding: ".85rem 1rem", borderRadius: 8,
                      background: "var(--surface-2)", border: "1px solid var(--border)",
                      fontSize: ".83rem", color: "var(--text-2)",
                    }}>
                      No specific client selected — the hunt will use platform-wide CTI sources.
                      You can continue without selecting a connector.
                    </div>
                  ) : clientIntegrations.length === 0 ? (
                    <div style={{
                      padding: "1.5rem", borderRadius: 8, textAlign: "center",
                      background: "var(--surface-2)", border: "1px solid var(--border)",
                    }}>
                      <div style={{ fontSize: ".9rem", fontWeight: 600, color: "var(--text-1)", marginBottom: ".4rem" }}>
                        No configured data sources
                      </div>
                      <div style={{ fontSize: ".82rem", color: "var(--text-2)", lineHeight: 1.6, marginBottom: ".75rem" }}>
                        This client hasn't configured any data sources yet. Ask them to set up an
                        integration at <code>/client/integrations</code> before launching a hunt.
                      </div>
                      <button
                        className="portal-button portal-button--secondary"
                        onClick={() => { setStep(1); setSelectedPlatform(""); }}
                      >
                        ← Back
                      </button>
                    </div>
                  ) : (
                    <div style={{ display: "flex", flexDirection: "column", gap: ".6rem", marginBottom: "1.25rem" }}>
                      {clientIntegrations.map((entry) => {
                        const intStatus = entry.integration?.status || "unknown";
                        const isSelected = selectedPlatform === entry.platform;
                        return (
                          <button
                            key={entry.platform}
                            type="button"
                            onClick={() => setSelectedPlatform(entry.platform)}
                            style={{
                              display: "flex", alignItems: "center", gap: ".9rem",
                              padding: ".9rem 1rem", borderRadius: 8, textAlign: "left", width: "100%",
                              border: `2px solid ${isSelected ? "var(--accent)" : "var(--border)"}`,
                              background: isSelected ? "var(--accent)08" : "var(--surface-2)",
                              cursor: "pointer", transition: "border-color .15s, background .15s",
                            }}
                          >
                            <div style={{
                              width: 16, height: 16, borderRadius: "50%", flexShrink: 0,
                              border: `2px solid ${isSelected ? "var(--accent)" : "var(--border-2)"}`,
                              background: isSelected ? "var(--accent)" : "transparent",
                            }} />
                            <div style={{ flex: 1, minWidth: 0 }}>
                              <div style={{ display: "flex", alignItems: "center", gap: ".5rem", flexWrap: "wrap" }}>
                                <span style={{ fontWeight: 700, fontSize: ".9rem", color: "var(--text-1)" }}>
                                  {entry.display_name || entry.platform}
                                </span>
                                {entry.category && (
                                  <span style={{
                                    fontSize: ".65rem", padding: "1px 6px", borderRadius: 4,
                                    background: "var(--surface-3)", color: "var(--text-3)",
                                  }}>
                                    {entry.category}
                                  </span>
                                )}
                                <IntegrationStatusDot status={intStatus} />
                              </div>
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  )}

                  {/* Show continue button even for empty state (platform-wide) or when integrations loaded */}
                  {(!selectedClientId || clientIntegrations.length > 0) && (
                    <div style={{ display: "flex", gap: ".75rem", marginTop: "1rem" }}>
                      <button
                        className="portal-button portal-button--secondary"
                        onClick={() => setStep(1)}
                      >
                        ← Back
                      </button>
                      <button
                        className="portal-button portal-button--primary"
                        disabled={selectedClientId && clientIntegrations.length > 0 && selectedPlatform === ""}
                        onClick={() => setStep(3)}
                      >
                        {selectedPlatform
                          ? `Continue with ${selectedPlatform} →`
                          : "Continue →"}
                      </button>
                    </div>
                  )}
                </>
              ) : step > 2 ? (
                <ConfirmedBanner
                  iconKey="collection"
                  label={selectedPlatform || "Platform-wide CTI sources"}
                  sublabel={selectedPlatform ? "Integration connector selected" : "No specific connector — all CTI sources"}
                  onEdit={() => { setStep(2); setSelectedHypotheses(new Set()); }}
                  disabled={saving}
                />
              ) : null}
            </StepCard>

            {/* ── STEP 3: Threat hypothesis ─────────────────────────── */}
            <StepCard
              stepNum={3} current={step}
              title="What attack are we investigating?"
              subtitle="Pick a threat hypothesis — a structured attack pattern aligned to MITRE ATT&CK."
            >
              {step === 3 ? (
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
                          {c === "all" ? "All patterns" : (def.label || c)}
                        </button>
                      );
                    })}
                  </div>

                  {/* Count + clear */}
                  <div style={{ display: "flex", alignItems: "center", gap: ".6rem", marginBottom: ".7rem", fontSize: ".74rem", color: "var(--text-2)" }}>
                    <span>{visibleHypotheses.length} pattern{visibleHypotheses.length !== 1 ? "s" : ""} available</span>
                    {visibleHypotheses.length > 0 && (
                      <button
                        onClick={selectVisibleHypotheses}
                        style={{ background: "none", border: "none", cursor: "pointer", color: "var(--accent)", textDecoration: "underline", fontSize: ".72rem", padding: 0 }}
                      >
                        Select all {visibleHypotheses.length} visible
                      </button>
                    )}
                    {allHypotheses.length > visibleHypotheses.length && (
                      <button
                        onClick={selectAllHypotheses}
                        style={{ background: "none", border: "none", cursor: "pointer", color: "var(--accent)", textDecoration: "underline", fontSize: ".72rem", padding: 0 }}
                      >
                        Select all {allHypotheses.length}
                      </button>
                    )}
                    {selectedHypotheses.size > 0 && (
                      <>
                        <span style={{ color: "var(--accent)", fontWeight: 700 }}>· {selectedHypotheses.size} selected</span>
                        <button
                          onClick={() => setSelectedHypotheses(new Set())}
                          style={{ background: "none", border: "none", cursor: "pointer", color: "var(--text-2)", textDecoration: "underline", fontSize: ".72rem", padding: 0 }}
                        >
                          Clear
                        </button>
                      </>
                    )}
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
                          selected={selectedHypotheses.has(h.id)}
                          onSelect={(h) => toggleHyp(h.id)}
                        />
                      ))}
                    </div>
                  )}

                  <div style={{
                    marginTop: "1.25rem", paddingTop: "1rem",
                    borderTop: "1px solid var(--border)",
                    display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: ".75rem",
                  }}>
                    <button
                      className="portal-button portal-button--secondary portal-button--sm"
                      onClick={() => navigate("/admin/hunts/hypotheses/new")}
                    >
                      + Create custom pattern
                    </button>
                    <button
                      className="portal-button portal-button--primary"
                      disabled={selectedHypotheses.size === 0}
                      onClick={() => setStep(4)}
                    >
                      {selectedHypotheses.size === 0
                        ? "Select at least one pattern"
                        : selectedHypotheses.size === 1
                          ? `Continue with ${hyp?.attack_name} →`
                          : `Continue with ${selectedHypotheses.size} patterns →`}
                    </button>
                  </div>
                </>
              ) : step > 3 && selectedHypArr.length > 0 ? (
                <ConfirmedBanner
                  iconKey="hypothesis"
                  label={selectedHypArr.length === 1 ? hyp.attack_name : `${selectedHypArr.length} attack patterns selected`}
                  sublabel={selectedHypArr.length === 1
                    ? `${hyp.mitre_technique_id} · ${hyp.mitre_tactic} · ${hyp.severity_hint.toUpperCase()}`
                    : selectedHypArr.map(h => h.attack_name).join(", ")}
                  onEdit={() => { setStep(3); setSelectedHypotheses(new Set()); }}
                  disabled={saving}
                />
              ) : null}
            </StepCard>

            {/* ── STEP 4: Hunt parameters ────────────────────────────── */}
            <StepCard
              stepNum={4} current={step}
              title="Configure collection parameters"
              subtitle="Set the hunt scope — which pipeline phases to run and how far back to look."
            >
              {step === 4 ? (
                <Step4CollectionParams
                  periodDays={periodDays}
                  setPeriodDays={setPeriodDays}
                  extractTargets={extractTargets}
                  setExtractTargets={setExtractTargets}
                  selectedHypArr={selectedHypArr}
                  onContinue={() => setStep(5)}
                />
              ) : step > 4 ? (
                <ConfirmedBanner
                  iconKey="parameters"
                  label={`${periodDays}d · ${extractTargets.size > 0 ? `extract ${extractTargets.size} IOC type${extractTargets.size > 1 ? "s" : ""}` : "extract all types"}`}
                  sublabel="Collection parameters confirmed"
                  onEdit={() => setStep(4)}
                  disabled={saving}
                />
              ) : null}
            </StepCard>

            {/* ── STEP 5: Review & Launch ────────────────────────────── */}
            <StepCard
              stepNum={5} current={step}
              title="Review & launch the operation"
              subtitle="Confirm all parameters and launch the automated threat hunt pipeline."
            >
              {step === 5 && selectedHypArr.length > 0 && (
                <>
                  {/* Operation briefs — one per selected hypothesis */}
                  <div style={{ marginBottom: "1.5rem" }}>
                    <div style={{ fontSize: ".68rem", fontWeight: 700, textTransform: "uppercase", letterSpacing: ".07em", color: "var(--text-2)", marginBottom: ".75rem" }}>
                      {selectedHypArr.length === 1 ? "Operation brief" : `${selectedHypArr.length} hunts will be launched`}
                    </div>
                    {selectedHypArr.map((h) => {
                      const hSev = SEVERITY_COLOR[h.severity_hint] || SEVERITY_COLOR.info;
                      return (
                        <div key={h.id} style={{
                          background: hSev.bg, border: `1px solid ${hSev.border}`,
                          borderRadius: 8, padding: ".85rem 1rem", marginBottom: ".6rem",
                        }}>
                          <div style={{ display: "flex", alignItems: "center", gap: ".55rem", marginBottom: ".3rem" }}>
                            <span style={{ fontWeight: 700, fontSize: ".9rem", color: hSev.text, flex: 1 }}>{h.attack_name}</span>
                            <span style={{
                              fontSize: ".63rem", fontWeight: 700, padding: ".1rem .42rem", borderRadius: 999,
                              background: hSev.bg, color: hSev.text, border: `1px solid ${hSev.border}`, letterSpacing: ".02em",
                            }}>{h.severity_hint.toUpperCase()}</span>
                          </div>
                          <div style={{ display: "flex", gap: ".35rem", flexWrap: "wrap", marginBottom: ".35rem" }}>
                            <span style={{ fontSize: ".63rem", fontWeight: 700, padding: ".08rem .35rem", borderRadius: 4, background: "transparent", color: hSev.text, border: `1px solid ${hSev.border}`, fontFamily: "monospace" }}>{h.mitre_technique_id}</span>
                            <span style={{ fontSize: ".63rem", padding: ".08rem .35rem", borderRadius: 4, background: "transparent", color: hSev.text, border: `1px solid ${hSev.border}` }}>{h.mitre_tactic}</span>
                          </div>
                          <div style={{ fontSize: ".74rem", color: hSev.text, opacity: .75, lineHeight: 1.45 }}>{h.description}</div>
                        </div>
                      );
                    })}
                  </div>

                  {/* Shared parameters */}
                  <div style={{
                    borderRadius: 8, padding: ".75rem 1rem", marginBottom: "1.5rem",
                    background: "var(--surface-2)", border: "1px solid var(--border)",
                    display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(120px, 1fr))", gap: ".5rem",
                  }}>
                    {[
                      { k: "Target", v: selectedClient ? selectedClient.name : "Platform-wide" },
                      { k: "Data source", v: selectedPlatform || "All CTI sources" },
                      { k: "Period", v: `${periodDays} days` },
                      { k: "Extract", v: extractTargets.size > 0 ? `${extractTargets.size} IOC type${extractTargets.size > 1 ? "s" : ""}` : "All IOC types" },
                    ].map(({ k, v }) => (
                      <div key={k}>
                        <div style={{ fontSize: ".62rem", color: "var(--text-2)", textTransform: "uppercase", letterSpacing: ".05em", marginBottom: ".2rem" }}>{k}</div>
                        <div style={{ fontSize: ".78rem", fontWeight: 700, color: "var(--text-1)" }}>{v}</div>
                      </div>
                    ))}
                  </div>

                  {/* Pipeline visualization */}
                  <div style={{ marginBottom: "1.5rem" }}>
                    <div style={{ fontSize: ".75rem", fontWeight: 700, color: "var(--text-2)", textTransform: "uppercase", letterSpacing: ".06em", marginBottom: ".75rem" }}>
                      Pipeline that will run {selectedHypArr.length > 1 ? `(×${selectedHypArr.length})` : ""}
                    </div>
                    <div style={{ display: "flex", alignItems: "stretch", gap: 0, overflowX: "auto", paddingBottom: ".25rem" }}>
                      {PIPELINE_PHASES.map((phase, i) => (
                        <React.Fragment key={i}>
                          <div style={{
                            flex: "1 1 0", minWidth: 100,
                            background: phase.color + "0d",
                            border: `1.5px solid ${phase.color}30`,
                            borderRadius: 8, padding: ".65rem .75rem",
                            display: "flex", flexDirection: "column", gap: ".3rem",
                          }}>
                            <div style={{ width: 26, height: 26, borderRadius: 6, background: phase.color + "18", display: "flex", alignItems: "center", justifyContent: "center" }}>
                              <LIcon iconKey={phase.iconKey} size={13} color={phase.color} />
                            </div>
                            <div style={{ fontSize: ".72rem", fontWeight: 700, color: "var(--text-1)" }}>{phase.name}</div>
                            <div style={{ fontSize: ".64rem", color: "var(--text-2)", lineHeight: 1.4 }}>{phase.desc}</div>
                          </div>
                          {i < PIPELINE_PHASES.length - 1 && (
                            <div style={{ display: "flex", alignItems: "center", padding: "0 .2rem", color: "var(--text-3)", fontSize: ".9rem", flexShrink: 0 }}>→</div>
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
                        {selectedHypArr.length === 1
                          ? "The pipeline will start immediately and run in the background."
                          : `One combined hunt covering ${selectedHypArr.length} attack patterns will start immediately and run in the background.`}
                      </div>
                    </div>
                    <div style={{ display: "flex", gap: ".75rem" }}>
                      <button className="portal-button portal-button--secondary" onClick={() => setStep(4)} disabled={saving}>← Back</button>
                      <button
                        className="portal-button portal-button--primary"
                        onClick={handleLaunch}
                        disabled={saving}
                        style={{ padding: ".65rem 2rem", fontSize: ".95rem", fontWeight: 700 }}
                      >
                        {saving ? "Launching…" : (
                          <span style={{ display: "flex", alignItems: "center", gap: ".5rem" }}>
                            <LIcon iconKey="launch" size={15} color="#fff" />
                            {selectedHypArr.length === 1
                              ? "Launch Hunt"
                              : `Launch combined hunt (${selectedHypArr.length} patterns)`}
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
              selectedPlatform={selectedPlatform}
              selectedHypothesis={hyp}
              selectedHypCount={selectedHypArr.length}
              jobType={jobType}
              periodDays={periodDays}
            />
            <PipelinePreview hyp={hyp} jobType={jobType} />
          </div>
        </div>
      </div>

      {/* ── Multi-hunt confirmation modal ─────────────────────────────────── */}
      {confirmVisible && (
        <div style={{
          position: "fixed", inset: 0, zIndex: 1000,
          background: "rgba(0,0,0,0.65)", backdropFilter: "blur(4px)",
          display: "flex", alignItems: "center", justifyContent: "center",
        }}>
          <div style={{
            background: "var(--bg-card)", border: "1px solid var(--border-md)",
            borderRadius: 14, padding: "2rem", maxWidth: 460, width: "90%",
            boxShadow: "0 24px 60px rgba(0,0,0,0.5)",
          }}>
            <div style={{ fontSize: "1.1rem", fontWeight: 700, color: "var(--text-1)", marginBottom: ".5rem" }}>
              Launch combined hunt?
            </div>
            <div style={{ fontSize: ".85rem", color: "var(--text-2)", lineHeight: 1.6, marginBottom: "1.25rem" }}>
              You selected <strong style={{ color: "var(--accent)" }}>{selectedHypArr.length} attack patterns</strong>.
              This creates <strong>one merged hunt</strong> that runs collection, NLP, and correlation
              just once across all patterns — sharing context and IoCs between them.
            </div>
            <div style={{
              maxHeight: 180, overflowY: "auto", marginBottom: "1.25rem",
              display: "flex", flexDirection: "column", gap: ".3rem",
            }}>
              {selectedHypArr.map((h) => (
                <div key={h.id} style={{
                  display: "flex", alignItems: "center", gap: ".6rem",
                  fontSize: ".8rem", color: "var(--text-2)", padding: ".3rem .5rem",
                  borderRadius: 6, background: "var(--bg-input)",
                }}>
                  <span style={{ color: "var(--accent)", fontFamily: "monospace", fontSize: ".75rem", flexShrink: 0 }}>
                    {h.mitre_technique_id}
                  </span>
                  <span style={{ color: "var(--text-1)" }}>{h.attack_name}</span>
                </div>
              ))}
            </div>
            <div style={{ display: "flex", gap: ".75rem", justifyContent: "flex-end" }}>
              <button
                className="portal-button portal-button--secondary"
                onClick={() => setConfirmVisible(false)}
              >
                Cancel
              </button>
              <button
                className="portal-button portal-button--primary"
                onClick={doLaunch}
                style={{ fontWeight: 700 }}
              >
                Yes, launch combined hunt
              </button>
            </div>
          </div>
        </div>
      )}
    </AdminLayout>
  );
}
