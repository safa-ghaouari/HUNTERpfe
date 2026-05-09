import React, { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DataTable, EmptyState, ErrorState, FilterSelect, FormField, FormTextarea,
  LoadingState, Modal, Panel, PortalPageHeader, SearchBar, StatusPill, useToast,
} from "../../../components/PortalShell";
import { sigma } from "../../../services/sigmaApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

const LEVEL_OPTS = [
  { value: "",          label: "All levels" },
  { value: "critical",  label: "Critical" },
  { value: "high",      label: "High" },
  { value: "medium",    label: "Medium" },
  { value: "low",       label: "Low" },
  { value: "informational", label: "Informational" },
];

const LEVEL_TONE = {
  critical:      "critical",
  high:          "warning",
  medium:        "info",
  low:           "success",
  informational: "neutral",
};

const ENABLED_OPTS = [
  { value: "",      label: "All rules" },
  { value: "true",  label: "Enabled" },
  { value: "false", label: "Disabled" },
];

function ImportModal({ open, onClose, onImported }) {
  const toast = useToast();
  const [yaml,    setYaml]    = useState("");
  const [saving,  setSaving]  = useState(false);
  const [error,   setError]   = useState("");

  async function handleImport() {
    if (!yaml.trim()) { setError("Rule content is required."); return; }
    setSaving(true);
    setError("");
    try {
      await sigma.importRules({ rule_yaml: yaml.trim() });
      toast("Rule imported.", "success");
      setYaml("");
      onImported();
      onClose();
    } catch (err) {
      const detail = err.response?.data?.detail;
      setError(Array.isArray(detail) ? detail.map((d) => d.msg).join("; ") : detail || "Import failed.");
    } finally {
      setSaving(false);
    }
  }

  if (!open) return null;

  return (
    <Modal title="Import Sigma rule" onClose={() => { setYaml(""); setError(""); onClose(); }}>
      {error && <div className="login-error" style={{ marginBottom: ".75rem" }}>{error}</div>}
      <FormField label="Rule YAML" required hint="Paste a valid Sigma YAML rule. Backend validation applies.">
        <FormTextarea
          value={yaml}
          onChange={setYaml}
          rows={14}
          placeholder={"title: Example rule\nstatus: experimental\nlevel: high\ndetection:\n  ..."}
          style={{ fontFamily: "monospace", fontSize: ".84rem" }}
        />
      </FormField>
      <div style={{ display: "flex", gap: ".5rem" }}>
        <button className="portal-button portal-button--primary portal-button--sm" onClick={handleImport} disabled={saving}>
          {saving ? "Importing…" : "Import rule"}
        </button>
        <button className="portal-button portal-button--secondary portal-button--sm" onClick={() => { setYaml(""); setError(""); onClose(); }}>
          Cancel
        </button>
      </div>
    </Modal>
  );
}

export default function SigmaRulesPage() {
  const navigate = useNavigate();
  const toast = useToast();
  const [data, setData]       = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [search,   setSearch]   = useState("");
  const [level,    setLevel]    = useState("");
  const [enabled,  setEnabled]  = useState("");
  const [showImport, setShowImport] = useState(false);
  const [togglingId, setTogglingId] = useState(null);

  const load = useCallback(() => {
    setLoading(true);
    const params = {};
    if (level)   params.level   = level;
    if (enabled !== "") params.enabled = enabled === "true";
    sigma.listRules(params)
      .then((r) => { setData(r.data || []); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load Sigma rules."))
      .finally(() => setLoading(false));
  }, [level, enabled]);

  useEffect(() => { load(); }, [load]);

  async function handleToggle(rule) {
    setTogglingId(rule.id);
    try {
      if (rule.enabled) {
        await sigma.disableRule(rule.id);
        toast(`Rule "${rule.title}" disabled.`, "success");
      } else {
        await sigma.enableRule(rule.id);
        toast(`Rule "${rule.title}" enabled.`, "success");
      }
      load();
    } catch (err) {
      toast(err.response?.data?.detail || "Toggle failed.", "error");
    } finally {
      setTogglingId(null);
    }
  }

  const filtered = data.filter((r) => {
    if (!search) return true;
    const q = search.toLowerCase();
    return (
      (r.rule_id || "").toLowerCase().includes(q) ||
      (r.title   || "").toLowerCase().includes(q) ||
      (r.tags?.join(" ") || "").toLowerCase().includes(q)
    );
  });

  return (
    <AdminLayout>
      <ImportModal open={showImport} onClose={() => setShowImport(false)} onImported={load} />

      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Detection"
          title="Sigma Rules"
          subtitle={`${data.length} rule${data.length !== 1 ? "s" : ""}`}
          actions={
            <button className="portal-button portal-button--primary" onClick={() => setShowImport(true)}>
              + Import rule
            </button>
          }
        />

        <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
          <SearchBar value={search} onChange={setSearch} placeholder="Search title, ID, tags…" />
          <FilterSelect value={level}   onChange={setLevel}   options={LEVEL_OPTS}   placeholder="Level" />
          <FilterSelect value={enabled} onChange={setEnabled} options={ENABLED_OPTS} placeholder="Status" />
          <button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>
            Refresh
          </button>
        </div>

        {loading ? <LoadingState /> :
         error   ? <ErrorState label="Could not load Sigma rules." detail={error} onRetry={load} /> :
         filtered.length === 0 ? (
           <EmptyState
             label="No Sigma rules found."
             detail={data.length === 0 ? "Import a Sigma rule to get started." : "Try clearing filters."}
           />
         ) : (
           <Panel>
             <DataTable
               rowKey="id"
               rows={filtered}
               columns={[
                 { key: "title",    label: "Title",   render: (v) => v || "—" },
                 { key: "rule_id",  label: "Rule ID", render: (v) => v ? <code style={{ fontSize: ".8rem" }}>{v}</code> : "—" },
                 {
                   key: "level",
                   label: "Level",
                   render: (v) => v
                     ? <StatusPill tone={LEVEL_TONE[v] || "neutral"}>{v}</StatusPill>
                     : "—",
                 },
                 { key: "status",   label: "Status",  render: (v) => v || "—" },
                 {
                   key: "enabled",
                   label: "Enabled",
                   render: (v) => (
                     <StatusPill tone={v ? "success" : "neutral"}>{v ? "Enabled" : "Disabled"}</StatusPill>
                   ),
                 },
                 { key: "tags",     label: "Tags",    render: (v) => v?.length ? v.slice(0, 3).join(", ") + (v.length > 3 ? "…" : "") : "—" },
                 { key: "created_at", label: "Imported", render: fdt },
                 {
                   key: "id",
                   label: "Actions",
                   render: (id, row) => (
                     <div style={{ display: "flex", gap: ".3rem" }}>
                       <button
                         className="portal-button portal-button--secondary portal-button--sm"
                         onClick={(e) => { e.stopPropagation(); navigate(`/admin/sigma/rules/${id}`); }}
                       >
                         View
                       </button>
                       <button
                         className="portal-button portal-button--secondary portal-button--sm"
                         disabled={togglingId === id}
                         onClick={(e) => { e.stopPropagation(); handleToggle(row); }}
                       >
                         {row.enabled ? "Disable" : "Enable"}
                       </button>
                     </div>
                   ),
                 },
               ]}
               onRowClick={(row) => navigate(`/admin/sigma/rules/${row.id}`)}
             />
           </Panel>
         )}
      </div>
    </AdminLayout>
  );
}
