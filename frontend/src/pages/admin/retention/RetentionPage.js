import React, { useCallback, useEffect, useState } from "react";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  ConfirmDialog, EmptyState, ErrorState, FormField, FormInput,
  LoadingState, Panel, PortalPageHeader, StatusPill, useToast,
} from "../../../components/PortalShell";
import { retention } from "../../../services/retentionApi";

function SettingRow({ label, value, unit }) {
  return (
    <div style={{ display: "flex", gap: ".5rem", marginBottom: ".4rem", alignItems: "baseline" }}>
      <span style={{ fontSize: ".82rem", color: "var(--text-2)", minWidth: "200px" }}>{label}</span>
      <span style={{ fontSize: ".9rem", fontWeight: 600 }}>
        {value != null ? `${value}${unit ? ` ${unit}` : ""}` : "—"}
      </span>
    </div>
  );
}

function DryRunSummary({ result }) {
  if (!result) return null;
  const entries = Object.entries(result).filter(([k]) => k !== "status" && k !== "message");

  return (
    <div style={{ marginTop: "1rem", padding: "1rem", background: "var(--surface-2)", borderRadius: ".5rem" }}>
      <div style={{ fontSize: ".78rem", fontWeight: 700, textTransform: "uppercase", color: "var(--text-2)", marginBottom: ".5rem" }}>
        Dry-run result — no data deleted
      </div>
      {result.message && (
        <p style={{ margin: "0 0 .75rem", fontSize: ".9rem" }}>{result.message}</p>
      )}
      {entries.map(([k, v]) => (
        <SettingRow
          key={k}
          label={k.replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase())}
          value={v}
        />
      ))}
    </div>
  );
}

const CONFIRM_PHRASE = "APPLY_RETENTION";

export default function RetentionPage() {
  const toast = useToast();
  const [settings,   setSettings]   = useState(null);
  const [loading,    setLoading]    = useState(true);
  const [error,      setError]      = useState("");
  const [dryRunning, setDryRunning] = useState(false);
  const [dryResult,  setDryResult]  = useState(null);
  const [dryError,   setDryError]   = useState("");
  const [showConfirm, setShowConfirm] = useState(false);
  const [confirmText, setConfirmText] = useState("");
  const [running,    setRunning]    = useState(false);
  const [runResult,  setRunResult]  = useState(null);

  const load = useCallback(() => {
    setLoading(true);
    retention.getSettings()
      .then((r) => { setSettings(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load retention settings."))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => { load(); }, [load]);

  async function handleDryRun() {
    setDryRunning(true);
    setDryResult(null);
    setDryError("");
    try {
      const r = await retention.dryRun({});
      setDryResult(r.data);
      toast("Dry-run complete. No data was deleted.", "success");
    } catch (err) {
      setDryError(err.response?.data?.detail || "Dry-run failed.");
    } finally {
      setDryRunning(false);
    }
  }

  async function handleRun() {
    if (confirmText !== CONFIRM_PHRASE) return;
    setShowConfirm(false);
    setRunning(true);
    setRunResult(null);
    try {
      const r = await retention.runNow();
      setRunResult(r.data);
      toast("Retention run complete.", "success");
    } catch (err) {
      toast(err.response?.data?.detail || "Retention run failed.", "error");
    } finally {
      setRunning(false);
      setConfirmText("");
    }
  }

  return (
    <AdminLayout>
      {showConfirm && (
        <ConfirmDialog
          title="Apply retention policy?"
          message={`This will permanently delete data according to the configured policy. Type "${CONFIRM_PHRASE}" to confirm.`}
          onConfirm={handleRun}
          onCancel={() => { setShowConfirm(false); setConfirmText(""); }}
          danger
        />
      )}

      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="System"
          title="Data Retention"
          subtitle="Manage data lifecycle and cleanup policy"
          actions={
            <button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>
              Refresh
            </button>
          }
        />

        {loading ? <LoadingState /> :
         error   ? <ErrorState label="Could not load retention settings." detail={error} onRetry={load} /> : (
           <>
             <Panel title="Retention policy">
               {settings ? (
                 <div>
                   <div style={{ marginBottom: ".75rem" }}>
                     <StatusPill tone={settings.enabled ? "success" : "neutral"}>
                       {settings.enabled ? "Retention enabled" : "Retention disabled"}
                     </StatusPill>
                   </div>
                   <SettingRow label="Raw log retention"        value={settings.raw_log_retention_days}        unit="days" />
                   <SettingRow label="Connector run retention"  value={settings.connector_run_retention_days}  unit="days" />
                   <SettingRow label="Audit log retention"      value={settings.audit_log_retention_days}      unit="days" />
                   <SettingRow label="Sigma match retention"    value={settings.sigma_match_retention_days}    unit="days" />
                   <SettingRow label="Normalized event retention" value={settings.normalized_event_retention_days} unit="days" />
                 </div>
               ) : (
                 <EmptyState label="No retention policy configured." />
               )}
             </Panel>

             <Panel title="What retention deletes">
               <ul style={{ margin: 0, paddingLeft: "1.25rem" }}>
                 {[
                   "Raw log entries older than RAW_LOG_RETENTION_DAYS",
                   "Connector run records older than CONNECTOR_RUN_RETENTION_DAYS",
                   "Audit log entries older than AUDIT_LOG_RETENTION_DAYS",
                   "Sigma match results older than SIGMA_MATCH_RETENTION_DAYS",
                   "Normalized events older than NORMALIZED_EVENT_RETENTION_DAYS",
                 ].map((item, i) => (
                   <li key={i} style={{ fontSize: ".9rem", marginBottom: ".25rem" }}>{item}</li>
                 ))}
               </ul>
             </Panel>

             <Panel title="What retention never deletes automatically">
               <ul style={{ margin: 0, paddingLeft: "1.25rem" }}>
                 {[
                   "Reports and report PDFs in MinIO (managed separately)",
                   "Client records and tenant data",
                   "Alerts with active triage status",
                   "Hunt records",
                   "Sigma rules",
                   "Enrichment provider configuration",
                 ].map((item, i) => (
                   <li key={i} style={{ fontSize: ".9rem", marginBottom: ".25rem" }}>{item}</li>
                 ))}
               </ul>
             </Panel>

             <Panel
               title="Dry run"
               subtitle="Simulate retention — preview what would be deleted without making any changes"
             >
               {dryError && (
                 <div className="login-error" style={{ marginBottom: ".75rem" }}>{dryError}</div>
               )}
               <button
                 className="portal-button portal-button--secondary portal-button--sm"
                 onClick={handleDryRun}
                 disabled={dryRunning}
               >
                 {dryRunning ? "Running dry run…" : "Run dry run"}
               </button>
               <DryRunSummary result={dryResult} />
             </Panel>

             <Panel
               title="Apply retention"
               subtitle="Permanently delete data according to the configured policy"
             >
               <div style={{
                 padding: ".75rem 1rem", background: "#fef3c7", borderRadius: ".4rem",
                 marginBottom: "1rem", fontSize: ".9rem", color: "#78350f",
               }}>
                 <strong>Warning:</strong> Applying retention permanently deletes data. This action cannot be undone.
                 Run a dry run first to preview what will be deleted.
               </div>

               <FormField
                 label={`Type "${CONFIRM_PHRASE}" to enable the apply button`}
                 hint="This prevents accidental runs"
               >
                 <FormInput
                   value={confirmText}
                   onChange={setConfirmText}
                   placeholder={CONFIRM_PHRASE}
                 />
               </FormField>

               <button
                 className="portal-button portal-button--primary portal-button--sm"
                 onClick={() => setShowConfirm(true)}
                 disabled={running || confirmText !== CONFIRM_PHRASE}
               >
                 {running ? "Running…" : "Apply retention now"}
               </button>

               {runResult && (
                 <DryRunSummary result={{ ...runResult, message: runResult.message || "Retention run complete." }} />
               )}
             </Panel>
           </>
         )}
      </div>
    </AdminLayout>
  );
}
