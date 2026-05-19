import React, { useCallback, useEffect, useState } from "react";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  EmptyState, ErrorState, LoadingState, Panel, PortalPageHeader,
} from "../../../components/PortalShell";
import { triageRules } from "../../../api/triageRulesApi";
import { SEVERITY_PALETTE } from "../../../utils/badgeUtils";

// ── Constants ──────────────────────────────────────────────────────────────────

const SEVERITY_OPTS = ["", "info", "low", "medium", "high", "critical"];
const HUNT_TYPE_OPTS = ["full_hunt", "collection", "correlation"];

const SEVERITY_COLORS = {
  ...SEVERITY_PALETTE,
  info: { bg: "rgba(77,148,255,0.08)", border: "rgba(77,148,255,0.42)", text: "#4d94ff", dot: "#4d94ff" },
};

// ── Helpers ────────────────────────────────────────────────────────────────────

function SeverityBadge({ value }) {
  if (!value) return <span style={{ color: "var(--text-2)", fontSize: ".78rem" }}>Any</span>;
  const cfg = SEVERITY_COLORS[value] || SEVERITY_COLORS.info;
  return (
    <span style={{
      display: "inline-flex", alignItems: "center", gap: ".3rem",
      padding: ".15rem .52rem", borderRadius: 999,
      background: cfg.bg, color: cfg.text, border: `1px solid ${cfg.border}`,
      fontSize: ".72rem", fontWeight: 700, textTransform: "capitalize", letterSpacing: ".02em",
    }}>
      <span style={{ width: 6, height: 6, borderRadius: "50%", background: cfg.dot, display: "inline-block" }} />
      {value}+
    </span>
  );
}

function ActiveBadge({ active }) {
  return (
    <span style={{
      display: "inline-flex", alignItems: "center", gap: ".25rem",
      padding: ".15rem .48rem", borderRadius: 999, fontSize: ".71rem", fontWeight: 700,
      background: active ? "rgba(0,212,160,0.08)" : "transparent",
      color: active ? "#00d4a0" : "var(--text-2)",
      border: active ? "1px solid rgba(0,212,160,0.42)" : "1px solid var(--border-md)",
    }}>
      <span style={{
        width: 6, height: 6, borderRadius: "50%",
        background: active ? "#00d4a0" : "var(--text-3)",
        display: "inline-block",
      }} />
      {active ? "Active" : "Disabled"}
    </span>
  );
}

// ── Condition summary text ─────────────────────────────────────────────────────

function conditionSummary(rule) {
  const parts = [];
  if (rule.severity_min) parts.push(`Severity ≥ ${rule.severity_min}`);
  if (rule.title_keywords?.length) parts.push(`Title contains: ${rule.title_keywords.join(", ")}`);
  if (rule.mitre_technique_id) parts.push(`MITRE: ${rule.mitre_technique_id}`);
  if (rule.connector_type) parts.push(`Connector: ${rule.connector_type}`);
  return parts.length ? parts.join(" · ") : "Matches all alerts";
}

// ── Rule form modal ────────────────────────────────────────────────────────────

const EMPTY_FORM = {
  name: "", description: "", is_active: true, priority: 100,
  severity_min: "", title_keywords_raw: "", mitre_technique_id: "",
  connector_type: "", hunt_type: "full_hunt", hypothesis_id: "",
  period_days: 7, cooldown_minutes: 60,
};

function RuleModal({ rule, onSave, onClose }) {
  const editing = Boolean(rule);
  const [form, setForm] = useState(() => {
    if (!rule) return EMPTY_FORM;
    return {
      ...EMPTY_FORM,
      ...rule,
      severity_min: rule.severity_min || "",
      title_keywords_raw: (rule.title_keywords || []).join(", "),
      hypothesis_id: rule.hypothesis_id || "",
      connector_type: rule.connector_type || "",
      mitre_technique_id: rule.mitre_technique_id || "",
    };
  });
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  function set(field) {
    return (e) => setForm((f) => ({ ...f, [field]: e.target.value }));
  }
  function setCheck(field) {
    return (e) => setForm((f) => ({ ...f, [field]: e.target.checked }));
  }
  function setNum(field) {
    return (e) => setForm((f) => ({ ...f, [field]: Number(e.target.value) }));
  }

  async function handleSubmit(e) {
    e.preventDefault();
    setSaving(true);
    setError("");
    const payload = {
      name: form.name.trim(),
      description: form.description.trim() || null,
      is_active: form.is_active,
      priority: Number(form.priority),
      severity_min: form.severity_min || null,
      title_keywords: form.title_keywords_raw
        ? form.title_keywords_raw.split(",").map((s) => s.trim()).filter(Boolean)
        : null,
      mitre_technique_id: form.mitre_technique_id.trim() || null,
      connector_type: form.connector_type.trim() || null,
      hunt_type: form.hunt_type,
      hypothesis_id: form.hypothesis_id.trim() || null,
      period_days: Number(form.period_days),
      cooldown_minutes: Number(form.cooldown_minutes),
    };
    try {
      if (editing) {
        await triageRules.update(rule.id, payload);
      } else {
        await triageRules.create(payload);
      }
      onSave();
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to save rule.");
    } finally {
      setSaving(false);
    }
  }

  const inp = {
    style: {
      width: "100%", padding: ".45rem .65rem", borderRadius: 7,
      border: "1px solid var(--border)", background: "var(--surface-1)",
      color: "var(--text-1)", fontSize: ".85rem", boxSizing: "border-box",
    },
  };
  const row = { display: "grid", gridTemplateColumns: "1fr 1fr", gap: ".75rem" };
  const label = { fontSize: ".78rem", fontWeight: 600, color: "var(--text-2)", marginBottom: ".2rem", display: "block" };

  return (
    <div style={{
      position: "fixed", inset: 0, background: "rgba(0,0,0,.5)",
      display: "flex", alignItems: "center", justifyContent: "center",
      zIndex: 1000, padding: "1rem",
    }}>
      <div style={{
        background: "var(--bg-card, var(--surface-1))", borderRadius: 12,
        padding: "1.8rem", width: "100%", maxWidth: 640,
        maxHeight: "90vh", overflowY: "auto",
        boxShadow: "0 24px 48px rgba(0,0,0,.35)",
      }}>
        <div style={{ fontWeight: 700, fontSize: "1.05rem", color: "var(--text-1)", marginBottom: "1.4rem" }}>
          {editing ? "Edit Triage Rule" : "New Triage Rule"}
        </div>

        <form onSubmit={handleSubmit} style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>

          {/* Name + Priority */}
          <div style={row}>
            <div>
              <label style={label}>Rule Name *</label>
              <input {...inp} value={form.name} onChange={set("name")} required placeholder="e.g. High severity FTP alert" />
            </div>
            <div>
              <label style={label}>Priority (1 = highest)</label>
              <input {...inp} type="number" min={1} max={999} value={form.priority} onChange={setNum("priority")} />
            </div>
          </div>

          <div>
            <label style={label}>Description</label>
            <input {...inp} value={form.description} onChange={set("description")} placeholder="Optional description" />
          </div>

          {/* Active toggle */}
          <label style={{ display: "flex", alignItems: "center", gap: ".5rem", cursor: "pointer", fontSize: ".85rem", color: "var(--text-1)" }}>
            <input type="checkbox" checked={form.is_active} onChange={setCheck("is_active")} />
            Active (rule evaluates new alerts)
          </label>

          {/* Conditions section */}
          <div style={{
            borderTop: "1px solid var(--border)", paddingTop: "1rem",
            fontSize: ".8rem", fontWeight: 700, color: "var(--text-2)",
            textTransform: "uppercase", letterSpacing: ".06em",
          }}>Conditions — all specified must match</div>

          <div style={row}>
            <div>
              <label style={label}>Minimum Severity</label>
              <select {...inp} value={form.severity_min} onChange={set("severity_min")}>
                {SEVERITY_OPTS.map((s) => (
                  <option key={s} value={s}>{s || "Any severity"}</option>
                ))}
              </select>
            </div>
            <div>
              <label style={label}>MITRE Technique ID</label>
              <input {...inp} value={form.mitre_technique_id} onChange={set("mitre_technique_id")} placeholder="e.g. T1110" />
            </div>
          </div>

          <div>
            <label style={label}>Title Keywords (comma-separated, any match triggers)</label>
            <input {...inp} value={form.title_keywords_raw} onChange={set("title_keywords_raw")} placeholder="e.g. FTP, brute force, AnyDesk" />
          </div>

          <div>
            <label style={label}>Connector Type (optional)</label>
            <input {...inp} value={form.connector_type} onChange={set("connector_type")} placeholder="e.g. secureworks, wazuh" />
          </div>

          {/* Action section */}
          <div style={{
            borderTop: "1px solid var(--border)", paddingTop: "1rem",
            fontSize: ".8rem", fontWeight: 700, color: "var(--text-2)",
            textTransform: "uppercase", letterSpacing: ".06em",
          }}>Action — hunt to dispatch on match</div>

          <div style={row}>
            <div>
              <label style={label}>Hunt Type</label>
              <select {...inp} value={form.hunt_type} onChange={set("hunt_type")}>
                {HUNT_TYPE_OPTS.map((t) => (
                  <option key={t} value={t}>{t.replace("_", " ")}</option>
                ))}
              </select>
            </div>
            <div>
              <label style={label}>Period (days)</label>
              <input {...inp} type="number" min={1} max={365} value={form.period_days} onChange={setNum("period_days")} />
            </div>
          </div>

          <div style={row}>
            <div>
              <label style={label}>Hypothesis ID (optional)</label>
              <input {...inp} value={form.hypothesis_id} onChange={set("hypothesis_id")} placeholder="UUID of hypothesis" />
            </div>
            <div>
              <label style={label}>Cooldown (minutes)</label>
              <input {...inp} type="number" min={0} value={form.cooldown_minutes} onChange={setNum("cooldown_minutes")} />
              <div style={{ fontSize: ".72rem", color: "var(--text-2)", marginTop: ".2rem" }}>
                Min. wait between firings for same client
              </div>
            </div>
          </div>

          {error && (
            <div style={{ padding: ".6rem .9rem", borderRadius: 7, background: "rgba(255,77,114,0.08)", border: "1px solid rgba(255,77,114,0.42)", color: "#ff4d72", fontSize: ".8rem" }}>
              {error}
            </div>
          )}

          <div style={{ display: "flex", gap: ".6rem", justifyContent: "flex-end", marginTop: ".5rem" }}>
            <button type="button" className="portal-button portal-button--secondary" onClick={onClose}>Cancel</button>
            <button type="submit" className="portal-button portal-button--primary" disabled={saving}>
              {saving ? "Saving…" : editing ? "Save Changes" : "Create Rule"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

// ── Rule card ──────────────────────────────────────────────────────────────────

function RuleCard({ rule, onEdit, onToggle, onDelete }) {
  const [deleting, setDeleting] = useState(false);
  const [toggling, setToggling] = useState(false);

  async function handleDelete() {
    if (!window.confirm(`Delete rule "${rule.name}"?`)) return;
    setDeleting(true);
    try {
      await triageRules.delete(rule.id);
      onDelete();
    } catch {
      setDeleting(false);
    }
  }

  async function handleToggle() {
    setToggling(true);
    try {
      await triageRules.update(rule.id, { is_active: !rule.is_active });
      onToggle();
    } catch {
      setToggling(false);
    }
  }

  return (
    <div style={{
      background: "var(--bg-card, var(--surface-1))",
      border: "1px solid var(--border)",
      borderRadius: 10, padding: "1rem 1.2rem",
      display: "flex", flexDirection: "column", gap: ".65rem",
    }}>
      {/* Header */}
      <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", gap: ".5rem" }}>
        <div style={{ display: "flex", alignItems: "center", gap: ".5rem", flexWrap: "wrap", minWidth: 0 }}>
          <span style={{
            fontWeight: 700, fontSize: ".88rem", color: "var(--text-1)",
            overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap",
          }}>
            {rule.name}
          </span>
          <span style={{ fontSize: ".72rem", color: "var(--text-2)", flexShrink: 0 }}>
            Priority {rule.priority}
          </span>
          <ActiveBadge active={rule.is_active} />
        </div>
        <div style={{ display: "flex", gap: ".4rem", flexShrink: 0 }}>
          <button
            className="portal-button portal-button--secondary portal-button--sm"
            onClick={handleToggle}
            disabled={toggling}
            title={rule.is_active ? "Disable rule" : "Enable rule"}
          >
            {toggling ? "…" : rule.is_active ? "Disable" : "Enable"}
          </button>
          <button
            className="portal-button portal-button--secondary portal-button--sm"
            onClick={() => onEdit(rule)}
          >
            Edit
          </button>
          <button
            className="portal-button portal-button--secondary portal-button--sm"
            onClick={handleDelete}
            disabled={deleting}
            style={{ color: "#ef4444" }}
          >
            {deleting ? "…" : "Delete"}
          </button>
        </div>
      </div>

      {/* Description */}
      {rule.description && (
        <div style={{ fontSize: ".79rem", color: "var(--text-2)" }}>{rule.description}</div>
      )}

      {/* Condition chips */}
      <div style={{ display: "flex", flexWrap: "wrap", gap: ".4rem", alignItems: "center" }}>
        <span style={{ fontSize: ".72rem", color: "var(--text-2)", fontWeight: 600 }}>IF</span>
        <SeverityBadge value={rule.severity_min} />
        {rule.title_keywords?.length > 0 && (
          <span style={{
            padding: ".15rem .52rem", borderRadius: 999,
            background: "rgba(77,148,255,0.08)", border: "1px solid rgba(77,148,255,0.42)", color: "#4d94ff",
            fontSize: ".72rem", fontWeight: 600,
          }}>
            title: {rule.title_keywords.join(", ")}
          </span>
        )}
        {rule.mitre_technique_id && (
          <span style={{
            padding: ".15rem .52rem", borderRadius: 999,
            background: "rgba(176,102,255,0.08)", border: "1px solid rgba(176,102,255,0.42)", color: "#b066ff",
            fontSize: ".72rem", fontWeight: 600, fontFamily: "monospace",
          }}>
            {rule.mitre_technique_id}
          </span>
        )}
        {rule.connector_type && (
          <span style={{
            padding: ".15rem .52rem", borderRadius: 999,
            background: "transparent", border: "1px solid var(--border-md)", color: "var(--text-2)",
            fontSize: ".72rem", fontWeight: 600,
          }}>
            connector: {rule.connector_type}
          </span>
        )}
      </div>

      {/* Action row */}
      <div style={{ display: "flex", alignItems: "center", gap: ".5rem", flexWrap: "wrap" }}>
        <span style={{ fontSize: ".72rem", color: "var(--text-2)", fontWeight: 600 }}>THEN</span>
        <span style={{
          padding: ".15rem .52rem", borderRadius: 999,
          background: "rgba(0,212,160,0.08)", border: "1px solid rgba(0,212,160,0.42)", color: "#00d4a0",
          fontSize: ".72rem", fontWeight: 700,
        }}>
          Launch {rule.hunt_type.replace("_", " ")}
        </span>
        <span style={{ fontSize: ".72rem", color: "var(--text-2)" }}>
          · {rule.period_days}d lookback
          {rule.cooldown_minutes > 0 && ` · cooldown ${rule.cooldown_minutes}m`}
          {rule.hypothesis_id && ` · hypothesis set`}
        </span>
      </div>

      {/* Stats */}
      <div style={{ fontSize: ".72rem", color: "var(--text-2)", borderTop: "1px solid var(--border)", paddingTop: ".55rem" }}>
        Triggered {rule.trigger_count} time{rule.trigger_count !== 1 ? "s" : ""}
        {rule.last_triggered_at && ` · last ${new Date(rule.last_triggered_at).toLocaleString()}`}
      </div>
    </div>
  );
}

// ── Page ───────────────────────────────────────────────────────────────────────

/**
 * `TriageRulesView` renders the rules list + actions WITHOUT an AdminLayout
 * wrapper, so it can be embedded as a tab inside AlertsPage. The default
 * export below (`TriageRulesPage`) just wraps this view with AdminLayout
 * for direct route access at /admin/triage-rules (kept for backwards compat).
 */
export function TriageRulesView() {
  const [rules, setRules]       = useState([]);
  const [loading, setLoading]   = useState(true);
  const [error, setError]       = useState("");
  const [modal, setModal]       = useState(null); // null | "new" | rule object
  const [evalMsg, setEvalMsg]   = useState("");
  const [evaluating, setEvaluating] = useState(false);

  const load = useCallback(() => {
    setLoading(true);
    triageRules.list()
      .then((r) => { setRules(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load rules."))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => { load(); }, [load]);

  async function handleEvaluatePending() {
    setEvaluating(true);
    setEvalMsg("");
    try {
      const r = await triageRules.evaluatePending();
      const { evaluated, triggered } = r.data;
      setEvalMsg(`Evaluated ${evaluated} alert${evaluated !== 1 ? "s" : ""} — ${triggered} hunt${triggered !== 1 ? "s" : ""} triggered.`);
    } catch (e) {
      setEvalMsg("Error: " + (e.response?.data?.detail || e.message));
    } finally {
      setEvaluating(false);
    }
  }

  function closeModal() { setModal(null); }
  function afterSave()  { setModal(null); load(); }

  const active   = rules.filter((r) => r.is_active).length;
  const inactive = rules.length - active;

  return (
    <>
      {/* Toolbar — counts + action buttons (replaces the page header
          when this view is rendered as a tab inside AlertsPage) */}
      <div style={{
        display: "flex", justifyContent: "space-between", alignItems: "center",
        flexWrap: "wrap", gap: ".75rem", marginBottom: "1rem",
      }}>
        <div style={{ fontSize: ".88rem", color: "var(--text-2)" }}>
          <strong style={{ color: "var(--text-1)" }}>{rules.length}</strong>{" "}
          rule{rules.length !== 1 ? "s" : ""} ·{" "}
          <strong style={{ color: "var(--text-1)" }}>{active}</strong> active
          {inactive > 0 && (
            <span> · {inactive} inactive</span>
          )}
        </div>
        <div style={{ display: "flex", gap: ".6rem", flexWrap: "wrap" }}>
          <button
            className="portal-button portal-button--secondary"
            onClick={handleEvaluatePending}
            disabled={evaluating}
          >
            {evaluating ? "Evaluating…" : "↻ Evaluate pending alerts"}
          </button>
          <button
            className="portal-button portal-button--primary"
            onClick={() => setModal("new")}
          >
            + New Rule
          </button>
        </div>
      </div>

      <div>
        {/* Explanation banner */}
        <div style={{
          padding: "1rem 1.2rem", borderRadius: 10,
          background: "var(--surface-2)", border: "1px solid var(--border)",
          fontSize: ".82rem", color: "var(--text-2)", lineHeight: 1.6,
        }}>
          <strong style={{ color: "var(--text-1)" }}>How it works:</strong> When a new alert arrives
          (from the correlation engine or Secureworks), all active rules are evaluated in priority order.
          The first matching rule automatically dispatches a targeted hunt for that client.
          A cooldown prevents the same rule from re-firing too frequently per client.
        </div>

        {/* Eval result message */}
        {evalMsg && (
          <div style={{
            padding: ".7rem 1rem", borderRadius: 8,
            background: evalMsg.startsWith("Error") ? "rgba(255,77,114,0.08)" : "rgba(0,212,160,0.08)",
            border: evalMsg.startsWith("Error") ? "1px solid rgba(255,77,114,0.42)" : "1px solid rgba(0,212,160,0.42)",
            color: evalMsg.startsWith("Error") ? "#ff4d72" : "#00d4a0",
            fontSize: ".82rem",
          }}>
            {evalMsg}
          </div>
        )}

        {loading ? <LoadingState /> :
         error   ? <ErrorState label="Could not load rules." detail={error} onRetry={load} /> :
         rules.length === 0 ? (
           <EmptyState
             label="No triage rules yet."
             detail="Create a rule to automatically launch hunts when alerts match specific conditions."
           />
         ) : (
           <Panel title={`Rules (${rules.length})`}>
             <div style={{ display: "flex", flexDirection: "column", gap: ".75rem" }}>
               {rules.map((rule) => (
                 <RuleCard
                   key={rule.id}
                   rule={rule}
                   onEdit={(r) => setModal(r)}
                   onToggle={load}
                   onDelete={load}
                 />
               ))}
             </div>
           </Panel>
         )}
      </div>

      {modal && (
        <RuleModal
          rule={modal === "new" ? null : modal}
          onSave={afterSave}
          onClose={closeModal}
        />
      )}
    </>
  );
}

/**
 * Standalone-route wrapper kept for backwards compatibility with bookmarks
 * pointing at /admin/triage-rules. The same view also renders as a tab on
 * /admin/alerts?tab=triage-rules.
 */
export default function TriageRulesPage() {
  return (
    <AdminLayout>
      <TriageRulesView />
    </AdminLayout>
  );
}
