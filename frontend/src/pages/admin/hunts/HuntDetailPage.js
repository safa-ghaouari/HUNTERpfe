import React, { useCallback, useEffect, useRef, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DetailRow, EmptyState, ErrorState, LoadingState,
  Panel, PortalPageHeader, StatusPill, useToast,
} from "../../../components/PortalShell";
import HuntStatusBadge from "../../../components/hunts/HuntStatusBadge";
import { hunts } from "../../../api/huntsApi";
import { iocs as iocsApi } from "../../../api/iocsApi";
import { SEVERITY_PALETTE } from "../../../utils/badgeUtils";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }
function tc(v)  { return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase()); }

function fmtDuration(startISO, endISO) {
  if (!startISO || !endISO) return "—";
  const ms = new Date(endISO) - new Date(startISO);
  if (ms < 0 || isNaN(ms)) return "—";
  const s = Math.floor(ms / 1000);
  if (s < 60)   return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60)   return `${m}m ${s % 60}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

function SectionHeader({ children }) {
  return (
    <div style={{
      fontSize: ".68rem", fontWeight: 700, textTransform: "uppercase",
      letterSpacing: ".09em", color: "var(--text-2)",
      marginTop: "1.25rem", marginBottom: ".5rem",
      paddingBottom: ".3rem", borderBottom: "1px solid var(--border)",
    }}>
      {children}
    </div>
  );
}

const TABS = ["overview", "results"];

const JOB_TYPE_LABELS = {
  full_hunt:   "Full hunt",
  collection:  "Collection",
  nlp:         "NLP analysis",
  correlation: "Correlation",
  report_gen:  "Report gen",
};

const ACTIVE_STATUSES = new Set(["pending", "running"]);
const RERUNNABLE      = new Set(["failed", "cancelled"]);
const POLL_INTERVAL   = 5000;

// ── Overview Tab ──────────────────────────────────────────────────────────────

function OverviewTab({ hunt, onCancel, onRerun, cancelling }) {
  const canCancel = ACTIVE_STATUSES.has(hunt.status);
  const canRerun  = RERUNNABLE.has(hunt.status);

  const p = hunt.params || {};
  const hypNames = p.hypothesis_names || (p.hypothesis_name ? [p.hypothesis_name] : []);
  const mitreList = p.hypothesis_mitre_techniques || (p.hypothesis_mitre ? [p.hypothesis_mitre] : []);
  const extractTargets = p.extract_targets || [];

  return (
    <Panel
      title="Hunt details"
      actions={
        <div style={{ display: "flex", gap: ".5rem" }}>
          {canCancel && (
            <button
              className="portal-button portal-button--secondary portal-button--sm"
              onClick={onCancel}
              disabled={cancelling}
            >
              {cancelling ? "Cancelling…" : "Cancel hunt"}
            </button>
          )}
          {canRerun && (
            <button
              className="portal-button portal-button--primary portal-button--sm"
              onClick={onRerun}
            >
              Re-run hunt
            </button>
          )}
        </div>
      }
    >
      {/* ── Identity ──────────────────────────────────────────────────── */}
      <SectionHeader>Identity</SectionHeader>
      <div className="detail-section">
        <DetailRow label="Status" value={<HuntStatusBadge status={hunt.status} />} />
        <DetailRow label="Type"   value={JOB_TYPE_LABELS[hunt.type] || tc(hunt.type)} />
        <DetailRow label="Theme"  value={p.theme || "—"} />
        <DetailRow label="Hunt ID" value={<code style={{ fontSize: ".82rem", color: "var(--text-2)" }}>{hunt.id}</code>} />
      </div>

      {/* ── Scope ─────────────────────────────────────────────────────── */}
      <SectionHeader>Scope</SectionHeader>
      <div className="detail-section">
        <DetailRow
          label="Client"
          value={hunt.client_id
            ? <code style={{ fontSize: ".82rem" }}>{hunt.client_id}</code>
            : <span style={{ color: "var(--text-2)" }}>Platform-wide</span>}
        />
        <DetailRow label="Data source" value={p.platform || <span style={{ color: "var(--text-2)" }}>All CTI sources</span>} />
        <DetailRow label="Time period" value={p.period_days ? `${p.period_days} days` : "—"} />
      </div>

      {/* ── Attack patterns (hypotheses) ──────────────────────────────── */}
      {hypNames.length > 0 && (
        <>
          <SectionHeader>
            Attack pattern{hypNames.length > 1 ? `s (${hypNames.length})` : ""}
          </SectionHeader>
          <div className="detail-section">
            {hypNames.map((name, idx) => (
              <DetailRow
                key={idx}
                label={mitreList[idx] || `Pattern ${idx + 1}`}
                value={name}
              />
            ))}
            {p.hypothesis_tactic && hypNames.length === 1 && (
              <DetailRow label="MITRE tactic" value={p.hypothesis_tactic} />
            )}
          </div>
        </>
      )}

      {/* ── Collection config ─────────────────────────────────────────── */}
      {extractTargets.length > 0 && (
        <>
          <SectionHeader>Collection config</SectionHeader>
          <div className="detail-section">
            <DetailRow
              label="Extract"
              value={
                <div style={{ display: "flex", flexWrap: "wrap", gap: ".3rem" }}>
                  {extractTargets.map((t) => (
                    <span key={t} style={{
                      fontSize: ".72rem", padding: ".15rem .55rem", borderRadius: 999,
                      background: "rgba(77,148,255,0.08)", border: "1px solid rgba(77,148,255,0.42)",
                      color: "#4d94ff",
                    }}>
                      {t}
                    </span>
                  ))}
                </div>
              }
            />
          </div>
        </>
      )}

      {/* ── Timing ────────────────────────────────────────────────────── */}
      <SectionHeader>Timing</SectionHeader>
      <div className="detail-section">
        <DetailRow label="Created"  value={fdt(hunt.created_at)} />
        <DetailRow label="Started"  value={fdt(hunt.started_at)} />
        <DetailRow label="Finished" value={fdt(hunt.finished_at)} />
        <DetailRow label="Duration" value={fmtDuration(hunt.started_at, hunt.finished_at)} />
      </div>

      {/* ── Technical ─────────────────────────────────────────────────── */}
      {hunt.celery_task_id && (
        <>
          <SectionHeader>Technical</SectionHeader>
          <div className="detail-section">
            <DetailRow
              label="Celery task ID"
              value={<code style={{ fontSize: ".8rem", color: "var(--text-2)" }}>{hunt.celery_task_id}</code>}
            />
          </div>
        </>
      )}
    </Panel>
  );
}

// ── IoCs modal — opens when user clicks the "IoCs extracted" count ────────────

function IocsModal({ huntId, onClose }) {
  const [iocList, setIocList] = useState(null);
  const [error, setError]     = useState("");
  const [filterType, setFilterType] = useState("all");

  useEffect(() => {
    iocsApi.list({ hunting_job_id: huntId, limit: 500 })
      .then((r) => setIocList(r.data || []))
      .catch((e) => setError(e.response?.data?.detail || "Failed to load IoCs."));
  }, [huntId]);

  useEffect(() => {
    function onKey(e) { if (e.key === "Escape") onClose(); }
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [onClose]);

  const types = iocList ? [...new Set(iocList.map(i => i.type))].sort() : [];
  const filtered = (iocList || []).filter(i => filterType === "all" || i.type === filterType);

  return (
    <div
      onClick={onClose}
      style={{
        position: "fixed", inset: 0, zIndex: 1000,
        background: "rgba(0,0,0,0.65)", backdropFilter: "blur(4px)",
        display: "flex", alignItems: "center", justifyContent: "center",
      }}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        style={{
          background: "var(--bg-card)", border: "1px solid var(--border-md)",
          borderRadius: 14, width: "min(900px, 92vw)", maxHeight: "85vh",
          display: "flex", flexDirection: "column",
          boxShadow: "0 24px 60px rgba(0,0,0,0.5)",
        }}
      >
        {/* Header */}
        <div style={{
          padding: "1.25rem 1.5rem", borderBottom: "1px solid var(--border)",
          display: "flex", alignItems: "center", justifyContent: "space-between", gap: "1rem",
        }}>
          <div>
            <div style={{ fontSize: "1.05rem", fontWeight: 700, color: "var(--text-1)" }}>
              IoCs extracted by this hunt
            </div>
            <div style={{ fontSize: ".78rem", color: "var(--text-2)", marginTop: ".15rem" }}>
              {iocList === null
                ? "Loading…"
                : `${filtered.length} of ${iocList.length} shown${filterType !== "all" ? ` · filtered by ${filterType}` : ""}`}
            </div>
          </div>
          <button
            onClick={onClose}
            style={{
              background: "transparent", border: "1px solid var(--border-md)",
              color: "var(--text-1)", padding: ".4rem .75rem", borderRadius: 6,
              cursor: "pointer", fontSize: ".82rem",
            }}
          >
            Close ✕
          </button>
        </div>

        {/* Type filter chips */}
        {types.length > 0 && (
          <div style={{
            padding: ".75rem 1.5rem", borderBottom: "1px solid var(--border)",
            display: "flex", flexWrap: "wrap", gap: ".35rem",
          }}>
            <button
              onClick={() => setFilterType("all")}
              style={{
                fontSize: ".72rem", padding: ".25rem .7rem", borderRadius: 999, cursor: "pointer",
                border: `1.5px solid ${filterType === "all" ? "var(--accent)" : "var(--border)"}`,
                background: filterType === "all" ? "rgba(77,148,255,0.08)" : "transparent",
                color: filterType === "all" ? "var(--accent)" : "var(--text-2)",
                fontWeight: filterType === "all" ? 700 : 500,
              }}
            >
              All ({iocList?.length || 0})
            </button>
            {types.map((t) => {
              const count = iocList.filter(i => i.type === t).length;
              const active = filterType === t;
              return (
                <button
                  key={t}
                  onClick={() => setFilterType(t)}
                  style={{
                    fontSize: ".72rem", padding: ".25rem .7rem", borderRadius: 999, cursor: "pointer",
                    border: `1.5px solid ${active ? "var(--accent)" : "var(--border)"}`,
                    background: active ? "rgba(77,148,255,0.08)" : "transparent",
                    color: active ? "var(--accent)" : "var(--text-2)",
                    fontWeight: active ? 700 : 500,
                  }}
                >
                  {t} ({count})
                </button>
              );
            })}
          </div>
        )}

        {/* Body */}
        <div style={{ overflowY: "auto", padding: "0 1.5rem 1.25rem" }}>
          {error && (
            <div style={{ padding: "1rem", color: "#ff4d72" }}>{error}</div>
          )}
          {iocList === null && !error && (
            <div style={{ padding: "2rem", textAlign: "center" }}><LoadingState /></div>
          )}
          {iocList && filtered.length === 0 && (
            <div style={{ padding: "2rem", textAlign: "center", color: "var(--text-2)" }}>
              {iocList.length === 0
                ? "No IoCs extracted for this hunt."
                : "No IoCs match the current filter."}
            </div>
          )}
          {filtered.length > 0 && (
            <table style={{
              width: "100%", borderCollapse: "collapse", marginTop: ".75rem",
              fontSize: ".82rem",
            }}>
              <thead>
                <tr style={{ borderBottom: "1px solid var(--border)" }}>
                  <th style={{ textAlign: "left", padding: ".55rem .25rem", color: "var(--text-2)", fontSize: ".7rem", textTransform: "uppercase", letterSpacing: ".05em", fontWeight: 700 }}>Type</th>
                  <th style={{ textAlign: "left", padding: ".55rem .25rem", color: "var(--text-2)", fontSize: ".7rem", textTransform: "uppercase", letterSpacing: ".05em", fontWeight: 700 }}>Value</th>
                  <th style={{ textAlign: "left", padding: ".55rem .25rem", color: "var(--text-2)", fontSize: ".7rem", textTransform: "uppercase", letterSpacing: ".05em", fontWeight: 700 }}>Severity</th>
                  <th style={{ textAlign: "left", padding: ".55rem .25rem", color: "var(--text-2)", fontSize: ".7rem", textTransform: "uppercase", letterSpacing: ".05em", fontWeight: 700 }}>Confidence</th>
                  <th style={{ textAlign: "left", padding: ".55rem .25rem", color: "var(--text-2)", fontSize: ".7rem", textTransform: "uppercase", letterSpacing: ".05em", fontWeight: 700 }}>Source</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((ioc) => {
                  const sev = SEVERITY_PALETTE[ioc.severity?.toLowerCase()] || SEVERITY_PALETTE.medium;
                  return (
                    <tr key={ioc.id} style={{ borderBottom: "1px solid var(--border)" }}>
                      <td style={{ padding: ".5rem .25rem" }}>
                        <span style={{
                          fontSize: ".7rem", fontFamily: "monospace",
                          padding: ".1rem .45rem", borderRadius: 4,
                          background: "var(--bg-input)", color: "var(--text-2)",
                        }}>
                          {ioc.type}
                        </span>
                      </td>
                      <td style={{ padding: ".5rem .25rem", fontFamily: "monospace", fontSize: ".78rem", color: "var(--text-1)", wordBreak: "break-all" }}>
                        {ioc.value}
                      </td>
                      <td style={{ padding: ".5rem .25rem" }}>
                        <span style={{
                          fontSize: ".7rem", fontWeight: 700, textTransform: "uppercase",
                          padding: ".1rem .55rem", borderRadius: 999,
                          background: sev.bg, color: sev.text, border: `1px solid ${sev.border}`,
                        }}>
                          {ioc.severity}
                        </span>
                      </td>
                      <td style={{ padding: ".5rem .25rem", color: "var(--text-2)", fontSize: ".78rem" }}>
                        {ioc.confidence}%
                      </td>
                      <td style={{ padding: ".5rem .25rem", color: "var(--text-2)", fontSize: ".78rem" }}>
                        {ioc.source_type}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}

// ── Results Tab ───────────────────────────────────────────────────────────────

function ResultsTab({ hunt }) {
  const navigate = useNavigate();
  const [showIocsModal, setShowIocsModal] = useState(false);
  const rs = hunt.result_summary;

  if (hunt.status !== "success" || !rs) {
    return (
      <Panel title="Results">
        <EmptyState
          label={hunt.status === "success" ? "No result summary available." : "Hunt has not completed yet."}
          detail={hunt.status === "success"
            ? "The hunt completed but did not produce a result summary."
            : `Current status: ${hunt.status}. Results will appear here after the hunt succeeds.`}
        />
      </Panel>
    );
  }

  const iocsCount = rs.iocs_extracted ?? 0;

  return (
    <Panel title="Results">
      <div className="detail-section" style={{ marginBottom: "1.5rem" }}>
        {rs.iocs_extracted != null && (
          <DetailRow
            label="IoCs extracted"
            value={
              iocsCount > 0 ? (
                <button
                  type="button"
                  onClick={() => setShowIocsModal(true)}
                  style={{
                    background: "transparent", border: "none", padding: 0,
                    color: "var(--accent)", cursor: "pointer",
                    fontSize: ".88rem", fontWeight: 700, textDecoration: "underline",
                    textDecorationStyle: "dotted", textUnderlineOffset: "3px",
                  }}
                  title="Click to view the IoC list"
                >
                  {iocsCount} — view list →
                </button>
              ) : (
                <span>0</span>
              )
            }
          />
        )}
        {rs.iocs_seen_before != null && (
          <DetailRow label="IoCs seen before" value={String(rs.iocs_seen_before)} />
        )}
        {rs.alerts_created != null && (
          <DetailRow label="Alerts created"  value={String(rs.alerts_created)} />
        )}
        {rs.matched_assets != null && (
          <DetailRow label="Matched assets"  value={String(rs.matched_assets)} />
        )}
        {rs.sources_processed != null && (
          <DetailRow label="Sources processed" value={String(rs.sources_processed)} />
        )}
        {rs.items_processed != null && (
          <DetailRow label="Items processed"   value={String(rs.items_processed)} />
        )}
        {rs.report_id && (
          <DetailRow label="Report ID" value={<code style={{ fontSize: ".82rem", color: "var(--text-2)" }}>{rs.report_id}</code>} />
        )}
      </div>

      {/* Correlation outcome banner — make the zero-match case explicit so a
          clean hunt reads as "ran successfully, found nothing" rather than blank. */}
      {iocsCount > 0 && (rs.alerts_created ?? 0) === 0 && (rs.matched_assets ?? 0) === 0 && (
        <div
          style={{
            display: "flex", gap: ".6rem", alignItems: "flex-start",
            padding: ".9rem 1rem", marginBottom: "1.25rem",
            background: "var(--surface-2, rgba(120,180,255,0.06))",
            border: "1px solid var(--border, rgba(120,180,255,0.25))",
            borderRadius: "10px",
          }}
        >
          <span style={{ fontSize: "1.1rem", lineHeight: 1.2 }}>✓</span>
          <div style={{ fontSize: ".88rem", lineHeight: 1.5 }}>
            <strong>Correlation complete — no matches.</strong>{" "}
            None of the <strong>{iocsCount}</strong> extracted indicator{iocsCount !== 1 ? "s" : ""} matched this client&rsquo;s logs
            {rs.logs_ingested != null ? <> ({rs.logs_ingested} event{rs.logs_ingested !== 1 ? "s" : ""} searched)</> : null}.
            <div style={{ color: "var(--text-2)", marginTop: ".25rem" }}>
              The environment appears clean for this hypothesis. Correlation ran successfully; there was simply no overlap between the threat intelligence and observed activity.
            </div>
          </div>
        </div>
      )}

      <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap" }}>
        {hunt.client_id && (
          <button
            className="portal-button portal-button--secondary portal-button--sm"
            onClick={() => navigate(`/admin/clients/${hunt.client_id}`)}
          >
            View client →
          </button>
        )}
        {rs.alerts_created > 0 && (
          <button
            className="portal-button portal-button--secondary portal-button--sm"
            onClick={() => navigate(hunt.client_id
              ? `/admin/alerts?client_id=${hunt.client_id}`
              : "/admin/alerts"
            )}
          >
            View alerts →
          </button>
        )}
        {rs.report_id && (
          <button
            className="portal-button portal-button--secondary portal-button--sm"
            onClick={() => navigate(`/admin/reports/${rs.report_id}`)}
          >
            View report →
          </button>
        )}
      </div>

      {showIocsModal && (
        <IocsModal huntId={hunt.id} onClose={() => setShowIocsModal(false)} />
      )}
    </Panel>
  );
}

// ── Main page ─────────────────────────────────────────────────────────────────

export default function HuntDetailPage() {
  const { huntId }   = useParams();
  const navigate     = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const toast        = useToast();

  const [hunt, setHunt]         = useState(null);
  const [loading, setLoading]   = useState(true);
  const [error, setError]       = useState("");
  const [cancelling, setCancelling] = useState(false);

  const [launching, setLaunching] = useState(false);

  const tabParam = searchParams.get("tab");
  const [activeTab, setActiveTab] = useState(
    TABS.includes(tabParam) ? tabParam : "overview"
  );

  function selectTab(tab) {
    setActiveTab(tab);
    setSearchParams(tab !== "overview" ? { tab } : {}, { replace: true });
  }

  // Polling ref
  const pollRef = useRef(null);

  const loadHunt = useCallback(() => {
    hunts.get(huntId)
      .then((r) => { setHunt(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Hunt not found."))
      .finally(() => setLoading(false));
  }, [huntId]);

  useEffect(() => { loadHunt(); }, [loadHunt]);

  // Auto-poll when hunt is active
  useEffect(() => {
    if (!hunt) return;
    if (ACTIVE_STATUSES.has(hunt.status)) {
      pollRef.current = setInterval(loadHunt, POLL_INTERVAL);
    }
    return () => clearInterval(pollRef.current);
  }, [hunt?.status, loadHunt]);

  async function handleCancel() {
    setCancelling(true);
    try {
      await hunts.cancel(huntId);
      toast("Hunt cancelled.", "success");
      loadHunt();
    } catch (err) {
      toast(err.response?.data?.detail || "Failed to cancel hunt.", "error");
    } finally {
      setCancelling(false);
    }
  }

  async function handleRerunClick() {
    setLaunching(true);
    try {
      await hunts.run(huntId);
      toast("Hunt re-launched.", "success");
      loadHunt();
      selectTab("overview");
    } catch (err) {
      toast(err.response?.data?.detail || "Failed to launch hunt.", "error");
    } finally {
      setLaunching(false);
    }
  }

  if (loading) {
    return (
      <AdminLayout>
        <div className="portal-page-grid"><LoadingState /></div>
      </AdminLayout>
    );
  }

  if (error || !hunt) {
    return (
      <AdminLayout>
        <div className="portal-page-grid">
          <ErrorState label="Could not load hunt." detail={error} onRetry={loadHunt} />
        </div>
      </AdminLayout>
    );
  }

  const canRerun = RERUNNABLE.has(hunt.status);

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Hunts"
          title={hunt.params?.theme ? `Hunt: ${hunt.params.theme}` : `Hunt ${hunt.id.slice(0, 8)}…`}
          subtitle={
            <div style={{ display: "flex", gap: ".5rem", alignItems: "center", flexWrap: "wrap" }}>
              <HuntStatusBadge status={hunt.status} />
              <span style={{ color: "var(--text-2)", fontSize: ".9rem" }}>
                {JOB_TYPE_LABELS[hunt.type] || tc(hunt.type)}
              </span>
            </div>
          }
          actions={
            <div style={{ display: "flex", gap: ".5rem" }}>
              <button
                className="portal-button portal-button--secondary"
                onClick={() => navigate("/admin/hunts")}
              >
                ← All hunts
              </button>
              {canRerun && (
                <button
                  className="portal-button portal-button--primary"
                  onClick={handleRerunClick}
                  disabled={launching}
                >
                  {launching ? "Launching…" : "Re-run hunt"}
                </button>
              )}
            </div>
          }
        />

        {/* Tab bar */}
        <div style={{ display: "flex", gap: ".4rem", flexWrap: "wrap" }}>
          {TABS.map((tab) => (
            <button
              key={tab}
              className={`portal-button ${activeTab === tab ? "portal-button--primary" : "portal-button--secondary"}`}
              onClick={() => selectTab(tab)}
            >
              {tc(tab.replace("-", " "))}
            </button>
          ))}
        </div>

        {/* Tab content */}
        {activeTab === "overview" && (
          <OverviewTab
            hunt={hunt}
            onCancel={handleCancel}
            onRerun={handleRerunClick}
            cancelling={cancelling}
          />
        )}
        {activeTab === "results" && (
          <ResultsTab hunt={hunt} />
        )}
      </div>
    </AdminLayout>
  );
}
