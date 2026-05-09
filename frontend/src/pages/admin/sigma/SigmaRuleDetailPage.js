import React, { useCallback, useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DetailRow, EmptyState, ErrorState, LoadingState,
  Panel, PortalPageHeader, StatusPill, useToast,
} from "../../../components/PortalShell";
import MitreTechniqueBadge from "../../../components/mitre/MitreTechniqueBadge";
import { sigma } from "../../../services/sigmaApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

const LEVEL_TONE = {
  critical: "critical", high: "warning", medium: "info",
  low: "success", informational: "neutral",
};

export default function SigmaRuleDetailPage() {
  const { ruleId } = useParams();
  const navigate = useNavigate();
  const toast = useToast();

  const [rule, setRule]       = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [showRaw, setShowRaw] = useState(false);
  const [running, setRunning] = useState(false);
  const [toggling, setToggling] = useState(false);

  const load = useCallback(() => {
    setLoading(true);
    sigma.getRule(ruleId)
      .then((r) => { setRule(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Rule not found."))
      .finally(() => setLoading(false));
  }, [ruleId]);

  useEffect(() => { load(); }, [load]);

  async function handleToggle() {
    if (!rule) return;
    setToggling(true);
    try {
      if (rule.enabled) {
        await sigma.disableRule(ruleId);
        toast("Rule disabled.", "success");
      } else {
        await sigma.enableRule(ruleId);
        toast("Rule enabled.", "success");
      }
      load();
    } catch (err) {
      toast(err.response?.data?.detail || "Toggle failed.", "error");
    } finally {
      setToggling(false);
    }
  }

  async function handleRun() {
    setRunning(true);
    try {
      const r = await sigma.runRule(ruleId, {});
      const status = r.data?.status || "submitted";
      if (status === "error") {
        toast(r.data?.message || "Sigma backend unavailable.", "error");
      } else {
        toast("Rule execution submitted.", "success");
        navigate("/admin/sigma/executions");
      }
    } catch (err) {
      toast(err.response?.data?.detail || "Run failed.", "error");
    } finally {
      setRunning(false);
    }
  }

  if (loading) return <AdminLayout><div className="portal-page-grid"><LoadingState /></div></AdminLayout>;
  if (error || !rule) return (
    <AdminLayout>
      <div className="portal-page-grid">
        <ErrorState label="Could not load rule." detail={error} onRetry={() => navigate(0)} />
      </div>
    </AdminLayout>
  );

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Sigma Rules"
          title={rule.title || "Sigma rule"}
          subtitle={
            <span style={{ display: "flex", gap: ".5rem", alignItems: "center", flexWrap: "wrap" }}>
              {rule.level && <StatusPill tone={LEVEL_TONE[rule.level] || "neutral"}>{rule.level}</StatusPill>}
              <StatusPill tone={rule.enabled ? "success" : "neutral"}>{rule.enabled ? "Enabled" : "Disabled"}</StatusPill>
              {rule.status && <span style={{ color: "var(--text-2)", fontSize: ".9rem" }}>{rule.status}</span>}
            </span>
          }
          actions={
            <div style={{ display: "flex", gap: ".5rem" }}>
              <button
                className="portal-button portal-button--secondary"
                onClick={handleToggle}
                disabled={toggling}
              >
                {toggling ? "…" : rule.enabled ? "Disable" : "Enable"}
              </button>
              <button
                className="portal-button portal-button--primary"
                onClick={handleRun}
                disabled={running}
              >
                {running ? "Running…" : "Run rule"}
              </button>
              <button className="portal-button portal-button--secondary" onClick={() => navigate("/admin/sigma/rules")}>
                ← All rules
              </button>
            </div>
          }
        />

        <Panel title="Rule details">
          <div className="detail-section">
            {rule.rule_id && (
              <DetailRow label="Rule ID" value={<code style={{ fontSize: ".82rem" }}>{rule.rule_id}</code>} />
            )}
            <DetailRow label="Title"   value={rule.title || "—"} />
            <DetailRow label="Level"   value={rule.level ? <StatusPill tone={LEVEL_TONE[rule.level] || "neutral"}>{rule.level}</StatusPill> : "—"} />
            <DetailRow label="Status"  value={rule.status || "—"} />
            <DetailRow label="Enabled" value={<StatusPill tone={rule.enabled ? "success" : "neutral"}>{rule.enabled ? "Yes" : "No"}</StatusPill>} />
            {rule.description && (
              <DetailRow label="Description" value={rule.description} />
            )}
            <DetailRow label="Imported" value={fdt(rule.created_at)} />
            <DetailRow label="Updated"  value={fdt(rule.updated_at)} />
          </div>
        </Panel>

        {rule.tags?.length > 0 && (
          <Panel title="Tags">
            <div style={{ display: "flex", flexWrap: "wrap", gap: ".35rem" }}>
              {rule.tags.map((tag, i) => (
                <span key={i} style={{
                  padding: ".2rem .5rem",
                  background: "var(--surface-2)",
                  borderRadius: ".3rem",
                  fontSize: ".82rem",
                  fontFamily: "monospace",
                }}>
                  {tag}
                </span>
              ))}
            </div>
          </Panel>
        )}

        {rule.mitre_techniques?.length > 0 && (
          <Panel title="MITRE ATT&CK techniques">
            <div style={{ display: "flex", flexWrap: "wrap", gap: ".4rem" }}>
              {rule.mitre_techniques.map((t, i) => (
                <MitreTechniqueBadge key={i} techniqueId={t.technique_id} tactic={t.tactic} name={t.name} />
              ))}
            </div>
          </Panel>
        )}

        {rule.rule_yaml && (
          <Panel
            title="Raw rule"
            actions={
              <button
                className="portal-button portal-button--secondary portal-button--sm"
                onClick={() => setShowRaw((s) => !s)}
              >
                {showRaw ? "Collapse" : "Expand"}
              </button>
            }
          >
            {showRaw ? (
              <pre style={{
                margin: 0,
                padding: ".75rem",
                background: "var(--surface-2)",
                borderRadius: ".4rem",
                fontSize: ".82rem",
                overflowX: "auto",
                whiteSpace: "pre-wrap",
                wordBreak: "break-all",
                maxHeight: "400px",
                overflow: "auto",
              }}>
                {rule.rule_yaml}
              </pre>
            ) : (
              <div style={{ color: "var(--text-2)", fontSize: ".9rem" }}>Raw YAML hidden. Click Expand to view.</div>
            )}
          </Panel>
        )}

        <Panel title="Recent executions">
          <div style={{ fontSize: ".9rem", color: "var(--text-2)" }}>
            <button
              className="portal-button portal-button--secondary portal-button--sm"
              onClick={() => navigate(`/admin/sigma/executions?rule_id=${ruleId}`)}
            >
              View executions →
            </button>
          </div>
        </Panel>
      </div>
    </AdminLayout>
  );
}
