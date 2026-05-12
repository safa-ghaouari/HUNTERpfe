import React, { useCallback, useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { DataTable, EmptyState, ErrorState, LoadingState, StatusPill } from "../PortalShell";
import { hunts } from "../../services/huntsApi";
import { iocs } from "../../services/iocsApi";
import { correlations } from "../../services/correlationApi";

// ── Helpers ───────────────────────────────────────────────────────────────────

function tc(v) {
  return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}
function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }
function fdur(start, end) {
  if (!start) return null;
  const s = Math.round(((end ? new Date(end) : new Date()) - new Date(start)) / 1000);
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
}

// ── Pipeline stages ───────────────────────────────────────────────────────────

const STAGES = [
  { id: "hunt_created",      label: "Hunt Created",      short: "Created",    desc: "Hunt configured and queued by SOC analyst" },
  { id: "cti_collection",    label: "CTI Collection",    short: "CTI",        desc: "External threat intelligence gathered from configured sources" },
  { id: "nlp_analysis",      label: "NLP / AI Analysis", short: "NLP/AI",     desc: "Content classified, threat families identified, summaries generated" },
  { id: "ioc_extraction",    label: "IoC Extraction",    short: "IoC Extract",desc: "Indicators of compromise extracted from collected intelligence" },
  { id: "client_collection", label: "Client Collection", short: "Client Env", desc: "Internal environment data collected via connector" },
  { id: "correlation",       label: "Correlation",       short: "Correlate",  desc: "External IoCs matched against client internal data" },
  { id: "risk_scoring",      label: "Risk Scoring",      short: "Risk",       desc: "Findings scored, enriched, and mapped to MITRE ATT&CK" },
  { id: "report_gen",        label: "Report Generation", short: "Report",     desc: "Final report compiled for analyst review" },
];

// ── Stage derivation from coarse hunt status ──────────────────────────────────

function deriveStages(hunt) {
  if (!hunt) return STAGES.map((s) => ({ ...s, status: "pending" }));

  const st   = hunt.status;
  const rs   = hunt.result_summary || {};
  const hasIocs   = (rs.iocs_extracted  || 0) > 0;
  const hasAlerts = (rs.alerts_created  || 0) > 0;
  const hasReport = !!rs.report_id;

  const mark = (id, status, metric) => ({ id, status, metric: metric || null });

  if (st === "pending") {
    return STAGES.map((s, i) => ({
      ...s, ...mark(s.id, i === 0 ? "completed" : i === 1 ? "queued" : "pending"),
      metric: i === 0 ? (hunt.params?.theme || null) : null,
    }));
  }
  if (st === "cancelled") {
    return STAGES.map((s) => ({ ...s, status: s.id === "hunt_created" ? "completed" : "skipped" }));
  }
  if (st === "success") {
    return STAGES.map((s) => ({
      ...s, status: "completed",
      metric: s.id === "ioc_extraction" && rs.iocs_extracted != null ? `${rs.iocs_extracted} IoCs`
            : s.id === "correlation"   && rs.alerts_created  != null ? `${rs.alerts_created} alerts`
            : s.id === "report_gen"    && hasReport                  ? "Generated"
            : null,
    }));
  }
  if (st === "failed") {
    return STAGES.map((s) => {
      if (s.id === "hunt_created") return { ...s, status: "completed" };
      if (hasAlerts && ["cti_collection","nlp_analysis","ioc_extraction","client_collection","correlation"].includes(s.id)) return { ...s, status: "completed" };
      if (hasIocs && !hasAlerts && ["cti_collection","nlp_analysis","ioc_extraction"].includes(s.id)) return { ...s, status: "completed" };
      if (!hasIocs && !hasAlerts && s.id === "cti_collection") return { ...s, status: "failed", errorMsg: hunt.error_message };
      if (hasIocs && !hasAlerts && s.id === "correlation")     return { ...s, status: "failed", errorMsg: hunt.error_message };
      if (hasAlerts && s.id === "report_gen")                  return { ...s, status: "failed", errorMsg: hunt.error_message };
      return { ...s, status: "skipped" };
    });
  }
  // running
  if (hasReport) return STAGES.map((s) => ({
    ...s,
    status: s.id === "report_gen" ? "running" : ["hunt_created","cti_collection","nlp_analysis","ioc_extraction","client_collection","correlation","risk_scoring"].includes(s.id) ? "completed" : "pending",
  }));
  if (hasAlerts) return STAGES.map((s) => ({
    ...s,
    status: ["hunt_created","cti_collection","nlp_analysis","ioc_extraction","client_collection","correlation"].includes(s.id) ? "completed" : s.id === "risk_scoring" ? "running" : "pending",
    metric: s.id === "correlation" ? `${rs.alerts_created} alerts` : null,
  }));
  if (hasIocs) return STAGES.map((s) => ({
    ...s,
    status: ["hunt_created","cti_collection","nlp_analysis","ioc_extraction"].includes(s.id) ? "completed" : s.id === "client_collection" ? "running" : "pending",
    metric: s.id === "ioc_extraction" ? `${rs.iocs_extracted} IoCs` : null,
  }));
  return STAGES.map((s) => ({
    ...s,
    status: s.id === "hunt_created" ? "completed" : s.id === "cti_collection" ? "running" : "pending",
  }));
}

function calcProgress(stages, huntStatus) {
  if (huntStatus === "success") return 100;
  const done    = stages.filter((s) => s.status === "completed").length;
  const running = stages.filter((s) => s.status === "running").length;
  return Math.min(99, Math.round(((done + running * 0.5) / stages.length) * 100));
}

function activeLabel(stages) {
  const r = stages.find((s) => s.status === "running");
  if (r) return r.label;
  const q = stages.find((s) => s.status === "queued");
  if (q) return "Queued";
  if (stages.every((s) => s.status === "completed")) return "Complete";
  return "Pending";
}

// ── Design tokens ─────────────────────────────────────────────────────────────

const STATUS_COLOR = {
  completed: "#22c55e",
  running:   "var(--teal)",
  failed:    "var(--red)",
  warning:   "var(--amber)",
  queued:    "var(--text-2)",
  pending:   "var(--text-3)",
  skipped:   "var(--text-3)",
};
const STATUS_BG = {
  completed: "rgba(34,197,94,.12)",
  running:   "var(--teal-soft)",
  failed:    "var(--red-soft)",
  warning:   "var(--amber-soft)",
  queued:    "var(--border-md)",
  pending:   "var(--border)",
  skipped:   "var(--border)",
};
const HUNT_ACCENT = {
  running:   "var(--teal)",
  success:   "#22c55e",
  failed:    "var(--red)",
  cancelled: "var(--text-3)",
  pending:   "var(--amber)",
};
const HUNT_TONE = {
  running: "info", success: "success", failed: "critical",
  cancelled: "neutral", pending: "warning",
};
const SEV_TONE = { critical: "critical", high: "warning", medium: "info", low: "success" };

const STAGE_ICON = {
  completed: "✓",
  running:   "▶",
  failed:    "✕",
  warning:   "!",
  queued:    "…",
  pending:   "",
  skipped:   "—",
};

// ── Inline CSS injected once ──────────────────────────────────────────────────

const PIPELINE_STYLES = `
.hep-live-ring { animation: hepLiveRing 2s ease-in-out infinite; }
.hep-stage-run { animation: hepStageRun 2s ease-in-out infinite; }
.hep-step:hover { background: var(--bg-hover) !important; }
.hep-step { transition: background .15s, box-shadow .15s, border-color .15s; cursor: pointer; }
@keyframes hepLiveRing {
  0%,100% { box-shadow: 0 0 0 0 rgba(0,212,160,.5); }
  50%      { box-shadow: 0 0 0 6px rgba(0,212,160,0); }
}
@keyframes hepStageRun {
  0%,100% { box-shadow: 0 0 0 3px var(--teal-soft); }
  50%      { box-shadow: 0 0 0 6px var(--teal-glow); }
}
`;

// ── Section A: Hunt Overview Card ─────────────────────────────────────────────

function HuntOverviewCard({ hunt, stages, onViewDetails }) {
  const [, tick] = useState(0);
  const isActive = hunt.status === "running" || hunt.status === "pending";
  const accent   = HUNT_ACCENT[hunt.status] || "var(--text-3)";
  const progress = calcProgress(stages, hunt.status);
  const stageLbl = activeLabel(stages);

  useEffect(() => {
    if (!isActive) return;
    const t = setInterval(() => tick((n) => n + 1), 1000);
    return () => clearInterval(t);
  }, [isActive]);

  const dur = fdur(hunt.started_at || hunt.created_at, hunt.finished_at);
  const rs  = hunt.result_summary || {};

  return (
    <div style={{
      background: "var(--bg-card)",
      border: "1px solid var(--border-md)",
      borderTop: `3px solid ${accent}`,
      borderRadius: 12,
      padding: "1.25rem 1.5rem 1.1rem",
    }}>
      {/* Top row */}
      <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", gap: "1rem", flexWrap: "wrap", marginBottom: "0.9rem" }}>
        <div style={{ display: "flex", flexDirection: "column", gap: "0.3rem" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "0.6rem", flexWrap: "wrap" }}>
            {isActive && (
              <span
                className="hep-live-ring"
                style={{
                  width: 8, height: 8, borderRadius: "50%",
                  background: "var(--teal)", flexShrink: 0,
                }}
              />
            )}
            <StatusPill tone={HUNT_TONE[hunt.status] || "neutral"}>{tc(hunt.status)}</StatusPill>
            <span style={{ fontSize: ".72rem", fontWeight: 700, letterSpacing: ".1em", textTransform: "uppercase", color: "var(--text-3)" }}>
              Active Hunt
            </span>
          </div>
          <div style={{
            fontSize: "1.18rem", fontWeight: 700,
            fontFamily: "Space Grotesk, sans-serif",
            color: "var(--text-1)", lineHeight: 1.2,
          }}>
            {hunt.params?.theme ? tc(hunt.params.theme) : "Threat Hunt"}
          </div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: "0.15rem 0.75rem", marginTop: "0.1rem" }}>
            <span style={{ fontSize: ".78rem", color: "var(--text-3)" }}>
              <span style={{ fontFamily: "IBM Plex Mono, monospace", color: "var(--text-2)" }}>
                {hunt.id?.slice(0, 14)}…
              </span>
            </span>
            {hunt.client_id && (
              <span style={{ fontSize: ".78rem", color: "var(--text-2)" }}>
                · Client: <strong style={{ color: "var(--text-1)" }}>{hunt.client_id}</strong>
              </span>
            )}
            {hunt.params?.period_days && (
              <span style={{ fontSize: ".78rem", color: "var(--text-2)" }}>
                · {hunt.params.period_days}-day window
              </span>
            )}
          </div>
        </div>
        {onViewDetails && (
          <button
            className="portal-button portal-button--secondary portal-button--sm"
            onClick={onViewDetails}
            style={{ flexShrink: 0 }}
          >
            View details →
          </button>
        )}
      </div>

      {/* Progress bar */}
      <div style={{ marginBottom: "0.85rem" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.35rem" }}>
          <span style={{ fontSize: ".77rem", color: "var(--text-2)" }}>
            Stage: <span style={{ color: "var(--text-1)", fontWeight: 600 }}>{stageLbl}</span>
          </span>
          <span style={{
            fontSize: ".77rem", fontWeight: 700,
            color: progress === 100 ? "#22c55e" : "var(--text-2)",
            fontFamily: "IBM Plex Mono, monospace",
          }}>
            {progress}%
          </span>
        </div>
        <div style={{ height: 5, background: "var(--border-md)", borderRadius: 3, overflow: "hidden" }}>
          <div style={{
            height: "100%",
            width: `${progress}%`,
            background: hunt.status === "failed"
              ? "var(--red)"
              : `linear-gradient(90deg, ${accent}, ${accent}cc)`,
            borderRadius: 3,
            transition: "width .6s ease",
          }} />
        </div>
      </div>

      {/* Meta row */}
      <div style={{ display: "flex", flexWrap: "wrap", gap: "0 1.5rem", fontSize: ".77rem", color: "var(--text-2)" }}>
        {hunt.created_at && (
          <span>Created <span style={{ color: "var(--text-1)" }}>{fdt(hunt.created_at)}</span></span>
        )}
        {hunt.started_at && (
          <span>Started <span style={{ color: "var(--text-1)" }}>{new Date(hunt.started_at).toLocaleTimeString()}</span></span>
        )}
        {dur && (
          <span>Duration <span style={{ color: "var(--text-1)", fontFamily: "IBM Plex Mono, monospace" }}>{dur}</span></span>
        )}
        {rs.iocs_extracted != null && (
          <span>IoCs <span style={{ color: "var(--teal)", fontWeight: 700, fontFamily: "IBM Plex Mono, monospace" }}>{rs.iocs_extracted}</span></span>
        )}
        {rs.alerts_created != null && (
          <span>Alerts <span style={{ color: rs.alerts_created > 0 ? "var(--amber)" : "var(--text-1)", fontWeight: 700 }}>{rs.alerts_created}</span></span>
        )}
      </div>

      {hunt.error_message && (
        <div style={{
          marginTop: "0.85rem", background: "var(--red-soft)",
          border: "1px solid rgba(255,77,114,.2)", borderRadius: 8,
          padding: ".65rem 1rem", fontSize: ".81rem", color: "var(--red)",
        }}>
          <span style={{ fontWeight: 700 }}>Error: </span>{hunt.error_message}
        </div>
      )}
    </div>
  );
}

// ── Section B: Pipeline Step Card ─────────────────────────────────────────────

function StageStepCard({ stage, index, isSelected, onClick }) {
  const isDone = stage.status === "completed";
  const isRun  = stage.status === "running";
  const isFail = stage.status === "failed";
  const isSkip = stage.status === "skipped" || stage.status === "pending";
  const color  = STATUS_COLOR[stage.status] || STATUS_COLOR.pending;
  const bg     = STATUS_BG[stage.status]    || STATUS_BG.pending;

  return (
    <button
      className="hep-step"
      onClick={onClick}
      aria-pressed={isSelected}
      aria-label={`${stage.label}: ${stage.status}. ${isSelected ? "Selected." : "Click to view details."}`}
      style={{
        display: "flex", flexDirection: "column", alignItems: "flex-start",
        gap: "0.4rem", textAlign: "left",
        padding: "0.85rem 1rem", borderRadius: 10,
        background: isSelected ? "var(--bg-hover)" : "var(--bg-card)",
        border: `1px solid ${isSelected ? "var(--teal)" : "var(--border)"}`,
        boxShadow: isSelected ? "0 0 0 1px var(--teal-soft)" : "none",
        width: "100%", cursor: "pointer",
        outline: "none",
      }}
    >
      {/* Icon + step number */}
      <div style={{ display: "flex", alignItems: "center", gap: "0.55rem", width: "100%" }}>
        <div
          className={isRun ? "hep-stage-run" : undefined}
          style={{
            width: 26, height: 26, borderRadius: "50%", flexShrink: 0,
            background: isDone ? color : isFail ? color : isRun ? "transparent" : "var(--bg-base)",
            border: `2px solid ${isSkip && !isDone ? "var(--border-md)" : color}`,
            display: "flex", alignItems: "center", justifyContent: "center",
            fontSize: ".72rem", fontWeight: 800,
            color: isDone || isFail ? "#fff" : color,
          }}
        >
          {STAGE_ICON[stage.status] || (
            <span style={{ fontSize: ".65rem", color: "var(--text-3)", fontWeight: 600 }}>
              {index + 1}
            </span>
          )}
        </div>
        <span style={{
          fontSize: ".72rem", fontWeight: 700,
          textTransform: "uppercase", letterSpacing: ".07em",
          color,
        }}>
          {stage.status}
        </span>
      </div>

      {/* Stage label */}
      <div style={{
        fontSize: ".84rem", fontWeight: isSelected || isRun ? 700 : 600,
        color: isSkip && !isDone && !isRun ? "var(--text-2)" : "var(--text-1)",
        lineHeight: 1.3,
      }}>
        {stage.label}
      </div>

      {/* Metric */}
      {stage.metric ? (
        <div style={{
          fontSize: ".72rem", fontWeight: 700, color: "var(--teal)",
          background: "var(--teal-soft)", borderRadius: 4,
          padding: ".1rem .45rem",
        }}>
          {stage.metric}
        </div>
      ) : isRun ? (
        <div style={{ fontSize: ".72rem", color: "var(--teal)", display: "flex", alignItems: "center", gap: ".3rem" }}>
          <span style={{ display: "inline-block", width: 5, height: 5, borderRadius: "50%", background: "var(--teal)" }} />
          In progress
        </div>
      ) : null}
    </button>
  );
}

function PipelineStepper({ stages, selectedId, onSelect }) {
  return (
    <div style={{
      background: "var(--bg-card)",
      border: "1px solid var(--border)",
      borderRadius: 12,
      padding: "1.1rem 1.25rem 1rem",
    }}>
      <div style={{
        display: "flex", justifyContent: "space-between", alignItems: "center",
        marginBottom: "0.9rem",
      }}>
        <div>
          <div style={{ fontSize: ".68rem", fontWeight: 700, letterSpacing: ".1em", textTransform: "uppercase", color: "var(--text-3)" }}>
            Execution Pipeline
          </div>
          <div style={{ fontSize: ".78rem", color: "var(--text-2)", marginTop: "0.15rem" }}>
            Select a stage to view operational details
          </div>
        </div>
        <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", justifyContent: "flex-end" }}>
          {[
            { status: "completed", color: "#22c55e" },
            { status: "running",   color: "var(--teal)" },
            { status: "failed",    color: "var(--red)" },
            { status: "pending",   color: "var(--text-3)" },
          ].map(({ status, color }) => (
            <span key={status} style={{ display: "flex", alignItems: "center", gap: ".3rem', fontSize: '.68rem', color: 'var(--text-2)'" }}>
              <span style={{ width: 7, height: 7, borderRadius: "50%", background: color, display: "inline-block" }} />
              <span style={{ fontSize: ".68rem", color: "var(--text-2)" }}>{tc(status)}</span>
            </span>
          ))}
        </div>
      </div>

      {/* Step grid */}
      <div style={{
        display: "grid",
        gridTemplateColumns: "repeat(4, 1fr)",
        gap: "0.6rem",
      }}>
        {stages.map((stage, i) => (
          <StageStepCard
            key={stage.id}
            stage={stage}
            index={i}
            isSelected={selectedId === stage.id}
            onClick={() => onSelect(selectedId === stage.id ? null : stage.id)}
          />
        ))}
      </div>

      <style>{`
        @media (max-width: 900px) {
          .hep-grid { grid-template-columns: repeat(2, 1fr) !important; }
        }
        @media (max-width: 600px) {
          .hep-grid { grid-template-columns: 1fr !important; }
        }
      `}</style>
    </div>
  );
}

// ── Section C: Stage Detail Panel ────────────────────────────────────────────

function SectionHeader({ label, sub }) {
  return (
    <div style={{ marginBottom: "0.85rem" }}>
      <div style={{ fontSize: ".68rem", fontWeight: 700, letterSpacing: ".1em", textTransform: "uppercase", color: "var(--text-3)", marginBottom: "0.15rem" }}>
        {label}
      </div>
      {sub && <div style={{ fontSize: ".8rem", color: "var(--text-2)" }}>{sub}</div>}
    </div>
  );
}

function MetaGrid({ rows }) {
  return (
    <div style={{ display: "grid", gridTemplateColumns: "180px 1fr", gap: "0.55rem 1rem" }}>
      {rows.filter(Boolean).map(([label, value]) => (
        <React.Fragment key={label}>
          <span style={{ fontSize: ".8rem", color: "var(--text-2)", alignSelf: "start" }}>{label}</span>
          <span style={{ fontSize: ".8rem", color: "var(--text-1)", fontWeight: 500 }}>{value ?? "—"}</span>
        </React.Fragment>
      ))}
    </div>
  );
}

function EndpointNote({ path }) {
  return (
    <div style={{
      marginTop: "0.85rem",
      background: "var(--bg-input)",
      border: "1px solid var(--border)",
      borderRadius: 8, padding: ".65rem 1rem",
      display: "flex", alignItems: "flex-start", gap: "0.65rem",
    }}>
      <span style={{ fontSize: ".72rem", fontWeight: 700, color: "var(--text-3)", textTransform: "uppercase", letterSpacing: ".08em", flexShrink: 0, paddingTop: "0.1rem" }}>
        Endpoint
      </span>
      <code style={{ fontSize: ".78rem", color: "var(--text-2)", wordBreak: "break-all" }}>
        {path}
      </code>
    </div>
  );
}

function IocTable({ hunt }) {
  const [data, setData]       = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [copied, setCopied]   = useState(null);

  useEffect(() => {
    setLoading(true);
    const params = hunt?.client_id ? { client_id: hunt.client_id, limit: 10 } : { limit: 10 };
    iocs.list(params)
      .then((r) => setData(Array.isArray(r.data) ? r.data : r.data?.items || r.data?.results || []))
      .catch((e) => setError(e.response?.data?.detail || e.message))
      .finally(() => setLoading(false));
  }, [hunt?.id, hunt?.client_id]);

  function copy(value) {
    navigator.clipboard?.writeText(value).then(() => {
      setCopied(value);
      setTimeout(() => setCopied(null), 1800);
    });
  }

  if (loading) return <LoadingState label="Loading indicators…" />;
  if (error)   return (
    <>
      <div style={{ fontSize: ".82rem", color: "var(--text-2)", marginBottom: "0.5rem" }}>
        Could not load IoC records: {error}
      </div>
      <EndpointNote path="GET /admin/iocs" />
    </>
  );
  if (!data?.length) return (
    <>
      <EmptyState label="No indicators available yet." detail="IoCs will appear here once extraction completes." />
      <EndpointNote path="GET /admin/iocs" />
    </>
  );

  return (
    <>
      <DataTable
        rowKey={(r) => r.id || r.value}
        rows={data.slice(0, 10)}
        columns={[
          { key: "type", label: "Type", render: (v) => (
            <span style={{
              fontSize: ".71rem", fontWeight: 700, textTransform: "uppercase",
              letterSpacing: ".06em", color: "var(--blue)",
              background: "var(--blue-soft)", borderRadius: 4,
              padding: ".08rem .4rem",
            }}>{v || "—"}</span>
          )},
          { key: "value", label: "Value", render: (v) => (
            <code style={{ fontSize: ".78rem", wordBreak: "break-all" }}>{v}</code>
          )},
          { key: "severity", label: "Severity", render: (v) => v
            ? <StatusPill tone={SEV_TONE[v] || "neutral"}>{tc(v)}</StatusPill>
            : <span style={{ color: "var(--text-3)" }}>—</span>
          },
          { key: "confidence", label: "Confidence", render: (v) => v != null
            ? <span style={{ fontFamily: "IBM Plex Mono, monospace", fontSize: ".78rem" }}>{Math.round(Number(v) * 100)}%</span>
            : "—"
          },
          { key: "first_seen_at", label: "First Seen", render: fdt },
          { key: "__copy", label: "", render: (_, row) => (
            <button
              className="portal-button portal-button--secondary portal-button--sm"
              onClick={() => copy(row.value)}
              style={{ padding: ".18rem .55rem", fontSize: ".7rem", minWidth: 48 }}
            >
              {copied === row.value ? "Copied" : "Copy"}
            </button>
          )},
        ]}
      />
      {data.length >= 10 && (
        <div style={{ marginTop: "0.6rem", fontSize: ".76rem", color: "var(--text-2)", textAlign: "right" }}>
          Showing 10 most recent.{" "}
          <a href="/admin/iocs" style={{ color: "var(--teal)", fontWeight: 600 }}>View all in IoC Center →</a>
        </div>
      )}
    </>
  );
}

function CorrelationTable({ hunt }) {
  const [data, setData]       = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");

  useEffect(() => {
    setLoading(true);
    const params = hunt?.client_id ? { client_id: hunt.client_id, limit: 10 } : { limit: 10 };
    correlations.list(params)
      .then((r) => setData(Array.isArray(r.data) ? r.data : r.data?.items || r.data?.results || []))
      .catch((e) => setError(e.response?.data?.detail || e.message))
      .finally(() => setLoading(false));
  }, [hunt?.id, hunt?.client_id]);

  if (loading) return <LoadingState label="Loading correlation records…" />;
  if (error)   return (
    <>
      <div style={{ fontSize: ".82rem", color: "var(--text-2)", marginBottom: ".5rem" }}>Could not load correlations: {error}</div>
      <EndpointNote path="GET /admin/correlations" />
    </>
  );
  if (!data?.length) return (
    <EmptyState label="No correlation records found." detail="Matches will appear here once the correlation stage completes." />
  );

  return (
    <DataTable
      rowKey={(r) => r.id || r.ioc_value}
      rows={data.slice(0, 10)}
      columns={[
        { key: "ioc_value",       label: "Matched IoC",     render: (v) => <code style={{ fontSize: ".78rem" }}>{v || "—"}</code> },
        { key: "ioc_type",        label: "Type",            render: (v) => v ? <StatusPill tone="neutral">{tc(v)}</StatusPill> : "—" },
        { key: "internal_source", label: "Internal Source", render: (v) => v ? tc(v) : "—" },
        { key: "impacted_asset",  label: "Asset",           render: (v) => v || "—" },
        { key: "severity",        label: "Severity",        render: (v) => v ? <StatusPill tone={SEV_TONE[v] || "neutral"}>{tc(v)}</StatusPill> : "—" },
        { key: "created_at",      label: "Detected",        render: fdt },
      ]}
    />
  );
}

function StageDetail({ stageId, hunt, stages }) {
  const stage = stages.find((s) => s.id === stageId);
  if (!stage) return null;

  const statusColor = STATUS_COLOR[stage.status] || STATUS_COLOR.pending;

  function content() {
    if (stage.status === "pending" || stage.status === "queued") {
      return (
        <div style={{ padding: "1rem 0" }}>
          <EmptyState label={`${stage.label} — Waiting`} detail="This stage will begin once all preceding stages are complete." />
        </div>
      );
    }
    if (stage.status === "skipped") {
      return <EmptyState label={`${stage.label} — Skipped`} detail="This stage was skipped (hunt cancelled or not applicable)." />;
    }
    if (stage.status === "failed") {
      return (
        <div style={{
          background: "var(--red-soft)", border: "1px solid rgba(255,77,114,.22)",
          borderRadius: 10, padding: "1rem 1.25rem",
        }}>
          <div style={{ fontWeight: 700, color: "var(--red)", fontSize: ".88rem", marginBottom: ".5rem" }}>
            ✕ Stage failed
          </div>
          {hunt.error_message && (
            <pre style={{ margin: 0, fontSize: ".8rem", whiteSpace: "pre-wrap", wordBreak: "break-word", color: "var(--red)", opacity: .85 }}>
              {hunt.error_message}
            </pre>
          )}
        </div>
      );
    }

    switch (stage.id) {
      case "hunt_created":
        return (
          <>
            <SectionHeader label="Hunt Configuration" sub="Parameters set when the hunt was created" />
            <MetaGrid rows={[
              ["Hunt ID",           <code style={{ fontSize: ".82rem" }}>{hunt.id}</code>],
              ["Job Type",          tc(hunt.type)],
              ["Client",            hunt.client_id || "Platform-wide"],
              ["Theme / Category",  hunt.params?.theme || "—"],
              ["Period",            hunt.params?.period_days ? `${hunt.params.period_days} days` : "—"],
              ["Status",            <StatusPill tone={HUNT_TONE[hunt.status] || "neutral"}>{tc(hunt.status)}</StatusPill>],
              ["Created at",        fdt(hunt.created_at)],
              ["Started at",        fdt(hunt.started_at)],
              hunt.finished_at ? ["Finished at", fdt(hunt.finished_at)] : null,
            ]} />
          </>
        );

      case "cti_collection":
        return (
          <>
            <SectionHeader
              label="CTI Collection Records"
              sub="External intelligence sources queried during this hunt"
            />
            <div style={{ fontSize: ".82rem", color: "var(--text-2)", marginBottom: "0.75rem" }}>
              Per-hunt collection detail requires a dedicated backend endpoint. Once implemented, this panel will list each source, the items retrieved, publication dates, and linked IoC counts.
            </div>
            <EndpointNote path={`GET /admin/hunts/${hunt.id}/collections`} />
          </>
        );

      case "nlp_analysis":
        return (
          <>
            <SectionHeader
              label="NLP / AI Analysis Results"
              sub="Document classification, threat family detection, and extracted entities"
            />
            <div style={{ fontSize: ".82rem", color: "var(--text-2)", marginBottom: "0.75rem" }}>
              Per-hunt NLP results require a dedicated backend endpoint. Once implemented, this panel will list each article, its predicted category, confidence, identified threat families, and generated summaries.
            </div>
            <EndpointNote path={`GET /admin/hunts/${hunt.id}/nlp-results`} />
          </>
        );

      case "ioc_extraction":
        return (
          <>
            <SectionHeader
              label="Extracted Indicators of Compromise"
              sub="IPs, domains, URLs, hashes, CVEs, and email addresses extracted from collected intelligence"
            />
            <IocTable hunt={hunt} />
          </>
        );

      case "client_collection": {
        const hasClient = !!hunt.client_id;
        return (
          <>
            <SectionHeader
              label="Client Environment Collection"
              sub="Internal data collected via configured connector"
            />
            {hasClient ? (
              <MetaGrid rows={[
                ["Client ID",        hunt.client_id],
                ["Connection Type",  hunt.connection_type ? tc(hunt.connection_type) : "—"],
              ]} />
            ) : (
              <div style={{ fontSize: ".82rem", color: "var(--text-2)", marginBottom: "0.75rem" }}>
                No specific client assigned to this hunt (platform-wide scope).
              </div>
            )}
            <div style={{ fontSize: ".82rem", color: "var(--text-2)", marginTop: hasClient ? "0.85rem" : 0, marginBottom: "0.5rem" }}>
              Detailed collection records (connector health, logs collected, assets enumerated) require a dedicated backend endpoint.
            </div>
            <EndpointNote path={`GET /admin/hunts/${hunt.id}/client-collection`} />
          </>
        );
      }

      case "correlation":
        return (
          <>
            <SectionHeader
              label="Correlation Findings"
              sub="External IoCs matched against internal client data — firewall logs, DNS, EDR alerts, vulnerability data"
            />
            <CorrelationTable hunt={hunt} />
          </>
        );

      case "risk_scoring": {
        const rs = hunt.result_summary || {};
        return (
          <>
            <SectionHeader
              label="Risk Scoring & Enrichment"
              sub="Correlation findings scored, enriched, and mapped to MITRE ATT&CK"
            />
            {(rs.alerts_created != null || rs.iocs_extracted != null) && (
              <MetaGrid rows={[
                rs.iocs_extracted != null ? ["IoCs processed", String(rs.iocs_extracted)] : null,
                rs.alerts_created != null ? ["Alerts created",  String(rs.alerts_created)] : null,
              ]} />
            )}
            <div style={{ fontSize: ".82rem", color: "var(--text-2)", marginTop: ".85rem", marginBottom: ".5rem" }}>
              Per-finding risk scores, MITRE ATT&CK mappings, and enrichment source results require a dedicated backend endpoint.
            </div>
            <EndpointNote path={`GET /admin/hunts/${hunt.id}/risk-scores`} />
          </>
        );
      }

      case "report_gen": {
        const rs = hunt.result_summary || {};
        return (
          <>
            <SectionHeader label="Report Generation" sub="Final hunt report compiled for analyst review and client delivery" />
            {rs.report_id ? (
              <>
                <MetaGrid rows={[
                  ["Report ID", <code style={{ fontSize: ".82rem" }}>{rs.report_id}</code>],
                  ["Status",    <StatusPill tone="success">Generated</StatusPill>],
                ]} />
                <div style={{ marginTop: "1rem" }}>
                  <a
                    href={`/admin/reports/${rs.report_id}`}
                    className="portal-button portal-button--primary portal-button--sm"
                    style={{ display: "inline-flex" }}
                  >
                    View report →
                  </a>
                </div>
              </>
            ) : (
              <EmptyState
                label="Report not yet generated"
                detail="Report generation begins automatically after correlation and risk scoring complete."
              />
            )}
          </>
        );
      }

      default:
        return <EmptyState label="No detail available for this stage." />;
    }
  }

  return (
    <div style={{
      background: "var(--bg-card)",
      border: `1px solid var(--border-md)`,
      borderLeft: `3px solid ${statusColor}`,
      borderRadius: 12,
      overflow: "hidden",
    }}>
      {/* Detail panel header */}
      <div style={{
        padding: "0.9rem 1.25rem",
        borderBottom: "1px solid var(--border)",
        display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: ".5rem",
      }}>
        <div>
          <div style={{ fontWeight: 700, fontSize: ".95rem", color: "var(--text-1)" }}>
            {stage.label}
          </div>
          <div style={{ fontSize: ".78rem", color: "var(--text-2)", marginTop: ".1rem" }}>
            {stage.desc}
          </div>
        </div>
        <span style={{
          fontSize: ".7rem", fontWeight: 700, textTransform: "uppercase",
          letterSpacing: ".08em", color: statusColor,
          background: STATUS_BG[stage.status] || STATUS_BG.pending,
          borderRadius: 5, padding: ".2rem .6rem",
        }}>
          {stage.status}
        </span>
      </div>

      <div style={{ padding: "1.1rem 1.25rem" }}>
        {content()}
      </div>
    </div>
  );
}

// ── Empty state — no hunt ─────────────────────────────────────────────────────

function NoHuntCard({ onLaunch }) {
  return (
    <div style={{
      background: "var(--bg-card)",
      border: "1px solid var(--border)",
      borderRadius: 12,
      padding: "2.5rem 1.5rem",
      textAlign: "center",
    }}>
      <div style={{
        width: 48, height: 48, borderRadius: "50%",
        background: "var(--teal-soft)",
        display: "flex", alignItems: "center", justifyContent: "center",
        margin: "0 auto 1rem",
        fontSize: "1.3rem",
      }}>
        ▶
      </div>
      <div style={{ fontFamily: "Space Grotesk, sans-serif", fontWeight: 700, fontSize: "1.05rem", color: "var(--text-1)", marginBottom: ".4rem" }}>
        No active hunt running
      </div>
      <div style={{ fontSize: ".84rem", color: "var(--text-2)", marginBottom: "1.25rem", maxWidth: 340, margin: "0 auto .85rem" }}>
        Launch a threat hunt to see the live execution pipeline, stage-by-stage progress, extracted IoCs, and correlation results.
      </div>
      <button className="portal-button portal-button--primary" onClick={onLaunch}>
        + Launch a threat hunt
      </button>
    </div>
  );
}

// ── Main component ────────────────────────────────────────────────────────────

const POLL_MS = 8000;

export default function HuntExecutionPipeline() {
  const navigate   = useNavigate();
  const [hunt, setHunt]     = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]   = useState("");
  const [selected, setSelected] = useState(null);
  const pollRef = useRef(null);

  const fetchHunt = useCallback(async () => {
    const toList = (r) => Array.isArray(r.data) ? r.data : r.data?.items || r.data?.results || [];
    const running = toList(await hunts.list({ status: "running" }));
    if (running.length) return (await hunts.get(running[0].id)).data;
    const all = toList(await hunts.list({}));
    if (all.length)     return (await hunts.get(all[0].id)).data;
    return null;
  }, []);

  const load = useCallback(() => {
    fetchHunt()
      .then((h) => {
        setHunt(h);
        setError("");
        if (h) {
          const derived  = deriveStages(h);
          const runStage = derived.find((s) => s.status === "running");
          if (runStage) setSelected((prev) => prev || runStage.id);
        }
      })
      .catch((e) => setError(e.response?.data?.detail || e.message || "Failed to load hunt data."))
      .finally(() => setLoading(false));
  }, [fetchHunt]);

  useEffect(() => { load(); }, [load]);

  useEffect(() => {
    if (pollRef.current) clearInterval(pollRef.current);
    if (!hunt) return;
    if (hunt.status === "running" || hunt.status === "pending") {
      pollRef.current = setInterval(load, POLL_MS);
    }
    return () => { if (pollRef.current) clearInterval(pollRef.current); };
  }, [hunt?.status, load]);

  // Section label / divider
  function Divider({ label }) {
    return (
      <div style={{ display: "flex", alignItems: "center", gap: "0.75rem", margin: "0.25rem 0" }}>
        <span style={{ fontSize: ".68rem", fontWeight: 700, letterSpacing: ".1em", textTransform: "uppercase", color: "var(--text-3)", whiteSpace: "nowrap" }}>
          {label}
        </span>
        <div style={{ flex: 1, height: 1, background: "var(--border)" }} />
      </div>
    );
  }

  if (loading) {
    return (
      <div style={{ background: "var(--bg-card)", border: "1px solid var(--border)", borderRadius: 12, padding: "1.5rem" }}>
        <LoadingState label="Loading hunt pipeline…" />
      </div>
    );
  }

  if (error) {
    return (
      <div style={{ background: "var(--bg-card)", border: "1px solid var(--border)", borderRadius: 12, padding: "1.5rem" }}>
        <ErrorState
          label="Unable to load hunt pipeline"
          detail={error}
          onRetry={() => { setLoading(true); load(); }}
        />
      </div>
    );
  }

  if (!hunt) {
    return (
      <>
        <style>{PIPELINE_STYLES}</style>
        <Divider label="Hunt Execution Pipeline" />
        <NoHuntCard onLaunch={() => navigate("/admin/hunts/new")} />
      </>
    );
  }

  const stages = deriveStages(hunt);

  return (
    <>
      <style>{PIPELINE_STYLES}</style>

      <Divider label="Hunt Execution Pipeline" />

      {/* Section A */}
      <HuntOverviewCard
        hunt={hunt}
        stages={stages}
        onViewDetails={() => navigate(`/admin/hunts/${hunt.id}`)}
      />

      {/* Section B */}
      <PipelineStepper
        stages={stages}
        selectedId={selected}
        onSelect={setSelected}
      />

      {/* Section C */}
      {selected && (
        <StageDetail
          stageId={selected}
          hunt={hunt}
          stages={stages}
        />
      )}
    </>
  );
}
