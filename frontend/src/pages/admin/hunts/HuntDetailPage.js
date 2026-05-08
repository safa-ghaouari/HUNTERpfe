import React, { useCallback, useEffect, useRef, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DetailRow, EmptyState, ErrorState, LoadingState,
  Panel, PortalPageHeader, StatusPill, useToast,
} from "../../../components/PortalShell";
import HuntStatusBadge from "../../../components/hunts/HuntStatusBadge";
import ResourceWeightBadge from "../../../components/hunts/ResourceWeightBadge";
import ExecutionPlanPanel from "../../../components/hunts/ExecutionPlanPanel";
import PreflightPanel from "../../../components/hunts/PreflightPanel";
import HuntProgressTimeline from "../../../components/hunts/HuntProgressTimeline";
import HuntLaunchConfirmDialog from "../../../components/hunts/HuntLaunchConfirmDialog";
import { hunts } from "../../../services/huntsApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }
function tc(v)  { return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase()); }

const TABS = ["overview", "execution-plan", "preflight", "progress", "results"];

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
      <div className="detail-section">
        <DetailRow label="Hunt ID"   value={<code style={{ fontSize: ".85rem" }}>{hunt.id}</code>} />
        <DetailRow label="Type"      value={JOB_TYPE_LABELS[hunt.type] || tc(hunt.type)} />
        <DetailRow label="Status"    value={<HuntStatusBadge status={hunt.status} />} />
        <DetailRow label="Client"    value={hunt.client_id ? <code style={{ fontSize: ".85rem" }}>{hunt.client_id}</code> : "— (platform-wide)"} />
        <DetailRow label="Theme"     value={hunt.params?.theme || "—"} />
        <DetailRow label="Period"    value={hunt.params?.period_days ? `${hunt.params.period_days} days` : "—"} />
        <DetailRow label="Created"   value={fdt(hunt.created_at)} />
        <DetailRow label="Started"   value={fdt(hunt.started_at)} />
        <DetailRow label="Finished"  value={fdt(hunt.finished_at)} />
        {hunt.celery_task_id && (
          <DetailRow label="Task ID" value={<code style={{ fontSize: ".82rem" }}>{hunt.celery_task_id}</code>} />
        )}
      </div>
    </Panel>
  );
}

// ── Execution Plan Tab ────────────────────────────────────────────────────────

function ExecutionPlanTab({ huntId }) {
  const [plan, setPlan]       = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError]     = useState("");
  const [loaded, setLoaded]   = useState(false);

  const load = useCallback(() => {
    setLoading(true);
    setError("");
    hunts.getExecutionPlan(huntId)
      .then((r) => { setPlan(r.data); setLoaded(true); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load execution plan."))
      .finally(() => setLoading(false));
  }, [huntId]);

  useEffect(() => { load(); }, [load]);

  if (loading) return <LoadingState />;
  if (error)   return <ErrorState label="Could not load execution plan." detail={error} onRetry={load} />;
  if (!loaded) return null;

  return (
    <>
      <div style={{ display: "flex", justifyContent: "flex-end", marginBottom: ".5rem" }}>
        <button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>
          Refresh plan
        </button>
      </div>
      <ExecutionPlanPanel plan={plan} huntId={huntId} showCommandHint />
    </>
  );
}

// ── Preflight Tab ─────────────────────────────────────────────────────────────

function PreflightTab({ huntId, onLaunchReady }) {
  const [preflight, setPreflight] = useState(null);
  const [loading, setLoading]     = useState(false);
  const [error, setError]         = useState("");
  const [ran, setRan]             = useState(false);
  const toast = useToast();

  const run = useCallback(() => {
    setLoading(true);
    setError("");
    hunts.runPreflight(huntId)
      .then((r) => {
        setPreflight(r.data);
        setRan(true);
        if (r.data.can_run) {
          onLaunchReady(r.data, r.data.execution_plan);
        }
      })
      .catch((e) => setError(e.response?.data?.detail || "Preflight failed."))
      .finally(() => setLoading(false));
  }, [huntId, onLaunchReady]);

  if (!ran && !loading) {
    return (
      <Panel title="Preflight check">
        <EmptyState
          label="Preflight not yet run."
          detail="Run preflight to verify that all required services are available before launching."
        />
        <div style={{ marginTop: "1rem" }}>
          <button className="portal-button portal-button--primary portal-button--sm" onClick={run}>
            Run preflight
          </button>
        </div>
      </Panel>
    );
  }

  if (loading) return <LoadingState label="Running preflight…" />;
  if (error)   return (
    <>
      <ErrorState label="Preflight failed." detail={error} onRetry={run} />
      <div style={{ marginTop: ".75rem" }}>
        <button className="portal-button portal-button--secondary portal-button--sm" onClick={run}>
          Retry preflight
        </button>
      </div>
    </>
  );

  return (
    <>
      <div style={{ display: "flex", justifyContent: "flex-end", marginBottom: ".5rem" }}>
        <button className="portal-button portal-button--secondary portal-button--sm" onClick={run} disabled={loading}>
          Re-run preflight
        </button>
      </div>
      <PreflightPanel preflight={preflight} />
      {preflight?.execution_plan && (
        <ExecutionPlanPanel
          plan={preflight.execution_plan}
          huntId={huntId}
          showCommandHint={!preflight.can_run}
        />
      )}
    </>
  );
}

// ── Progress Tab ──────────────────────────────────────────────────────────────

function ProgressTab({ hunt, onRefresh }) {
  return <HuntProgressTimeline hunt={hunt} onRefresh={onRefresh} />;
}

// ── Results Tab ───────────────────────────────────────────────────────────────

function ResultsTab({ hunt }) {
  const navigate = useNavigate();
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

  return (
    <Panel title="Results">
      <div className="detail-section" style={{ marginBottom: "1.5rem" }}>
        {rs.iocs_extracted != null && (
          <DetailRow label="IoCs extracted"  value={String(rs.iocs_extracted)} />
        )}
        {rs.alerts_created != null && (
          <DetailRow label="Alerts created"  value={String(rs.alerts_created)} />
        )}
        {rs.report_id && (
          <DetailRow label="Report ID" value={<code style={{ fontSize: ".85rem" }}>{rs.report_id}</code>} />
        )}
      </div>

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
            onClick={() => navigate(`/admin/reports`)}
          >
            View reports →
          </button>
        )}
      </div>

      <div style={{ marginTop: "1.25rem", fontSize: ".82rem", color: "var(--text-2)", borderTop: "1px solid var(--border)", paddingTop: ".75rem" }}>
        Full correlation and alert detail pages are available in later phases. Use the links above to navigate to those sections.
      </div>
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

  // Launch (re-run) flow state
  const [preflightResult, setPreflightResult]  = useState(null);
  const [planResult, setPlanResult]            = useState(null);
  const [showConfirm, setShowConfirm]          = useState(false);
  const [launching, setLaunching]              = useState(false);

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

  function handleRerunClick() {
    // If we already have preflight + plan from the Preflight tab, use those
    if (preflightResult) {
      openLaunchFlow(preflightResult, planResult);
    } else {
      // Fetch preflight first, then open confirm
      fetchPreflightThenLaunch();
    }
  }

  async function fetchPreflightThenLaunch() {
    setLaunching(true);
    try {
      const r = await hunts.runPreflight(huntId);
      const pf = r.data;
      if (pf.status === "blocked") {
        toast("Preflight blocked. Cannot launch. Check the Preflight tab for details.", "error");
        selectTab("preflight");
        return;
      }
      openLaunchFlow(pf, pf.execution_plan);
    } catch (err) {
      toast(err.response?.data?.detail || "Preflight failed.", "error");
    } finally {
      setLaunching(false);
    }
  }

  function openLaunchFlow(pf, plan) {
    setPreflightResult(pf);
    setPlanResult(plan);
    const needsConfirm =
      pf.status === "degraded" ||
      plan?.estimated_weight === "heavy" ||
      plan?.estimated_weight === "very_heavy";
    if (needsConfirm) {
      setShowConfirm(true);
    } else {
      doLaunch();
    }
  }

  async function doLaunch() {
    setShowConfirm(false);
    setLaunching(true);
    try {
      await hunts.run(huntId);
      toast("Hunt re-launched.", "success");
      loadHunt();
      selectTab("progress");
    } catch (err) {
      toast(err.response?.data?.detail || "Failed to launch hunt.", "error");
    } finally {
      setLaunching(false);
    }
  }

  // Called from PreflightTab when preflight completes — caches results for launch flow
  const handleLaunchReady = useCallback((pf, plan) => {
    setPreflightResult(pf);
    setPlanResult(plan);
  }, []);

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
              {planResult?.estimated_weight && (
                <ResourceWeightBadge weight={planResult.estimated_weight} />
              )}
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
                  {launching ? "Checking…" : "Re-run hunt"}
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
        {activeTab === "execution-plan" && (
          <ExecutionPlanTab huntId={huntId} />
        )}
        {activeTab === "preflight" && (
          <PreflightTab huntId={huntId} onLaunchReady={handleLaunchReady} />
        )}
        {activeTab === "progress" && (
          <ProgressTab hunt={hunt} onRefresh={loadHunt} />
        )}
        {activeTab === "results" && (
          <ResultsTab hunt={hunt} />
        )}

        {/* Launch confirm dialog */}
        {showConfirm && (
          <HuntLaunchConfirmDialog
            preflight={preflightResult}
            plan={planResult}
            onConfirm={doLaunch}
            onCancel={() => setShowConfirm(false)}
            running={launching}
          />
        )}
      </div>
    </AdminLayout>
  );
}
