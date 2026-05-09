import React, { useCallback, useEffect, useState } from "react";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DataTable, EmptyState, ErrorState, FilterSelect, FormField, FormInput,
  FormTextarea, LoadingState, Modal, Panel, PortalPageHeader, SearchBar, useToast,
} from "../../../components/PortalShell";
import MitreTechniqueBadge from "../../../components/mitre/MitreTechniqueBadge";
import { mitre } from "../../../services/mitreApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

const TACTIC_OPTS = [
  { value: "", label: "All tactics" },
  { value: "initial-access",       label: "Initial Access" },
  { value: "execution",            label: "Execution" },
  { value: "persistence",          label: "Persistence" },
  { value: "privilege-escalation", label: "Privilege Escalation" },
  { value: "defense-evasion",      label: "Defense Evasion" },
  { value: "credential-access",    label: "Credential Access" },
  { value: "discovery",            label: "Discovery" },
  { value: "lateral-movement",     label: "Lateral Movement" },
  { value: "collection",           label: "Collection" },
  { value: "command-and-control",  label: "Command and Control" },
  { value: "exfiltration",         label: "Exfiltration" },
  { value: "impact",               label: "Impact" },
];

function AddTechniqueModal({ open, onClose, onAdded }) {
  const toast = useToast();
  const [techniqueId,  setTechniqueId]  = useState("");
  const [name,         setName]         = useState("");
  const [tactic,       setTactic]       = useState("");
  const [description,  setDescription]  = useState("");
  const [url,          setUrl]          = useState("");
  const [saving,       setSaving]       = useState(false);
  const [error,        setError]        = useState("");

  function reset() { setTechniqueId(""); setName(""); setTactic(""); setDescription(""); setUrl(""); setError(""); }

  async function handleSubmit() {
    if (!techniqueId.trim()) { setError("Technique ID is required."); return; }
    if (!name.trim())        { setError("Name is required."); return; }

    const payload = { technique_id: techniqueId.trim(), name: name.trim() };
    if (tactic.trim())       payload.tactic      = tactic.trim();
    if (description.trim())  payload.description = description.trim();
    if (url.trim())          payload.url         = url.trim();

    setSaving(true);
    setError("");
    try {
      await mitre.createTechnique(payload);
      toast("Technique added.", "success");
      reset();
      onAdded();
      onClose();
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to add technique.");
    } finally {
      setSaving(false);
    }
  }

  if (!open) return null;

  return (
    <Modal title="Add MITRE technique" onClose={() => { reset(); onClose(); }}>
      {error && <div className="login-error" style={{ marginBottom: ".75rem" }}>{error}</div>}
      <FormField label="Technique ID" required hint="e.g. T1078 or T1078.001">
        <FormInput value={techniqueId} onChange={setTechniqueId} placeholder="T1078" />
      </FormField>
      <FormField label="Name" required>
        <FormInput value={name} onChange={setName} placeholder="Valid Accounts" />
      </FormField>
      <FormField label="Tactic">
        <FormInput value={tactic} onChange={setTactic} placeholder="e.g. initial-access" />
      </FormField>
      <FormField label="Description">
        <FormTextarea value={description} onChange={setDescription} rows={3} placeholder="Brief description…" />
      </FormField>
      <FormField label="MITRE URL">
        <FormInput value={url} onChange={setUrl} placeholder="https://attack.mitre.org/techniques/T1078/" />
      </FormField>
      <div style={{ display: "flex", gap: ".5rem", marginTop: ".25rem" }}>
        <button className="portal-button portal-button--primary portal-button--sm" onClick={handleSubmit} disabled={saving}>
          {saving ? "Adding…" : "Add technique"}
        </button>
        <button className="portal-button portal-button--secondary portal-button--sm" onClick={() => { reset(); onClose(); }}>
          Cancel
        </button>
      </div>
    </Modal>
  );
}

export default function MitreTechniquesPage() {
  const [data, setData]       = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [search, setSearch]   = useState("");
  const [tactic, setTactic]   = useState("");
  const [showAdd, setShowAdd] = useState(false);

  const load = useCallback(() => {
    setLoading(true);
    const params = {};
    if (tactic) params.tactic = tactic;
    mitre.listTechniques(params)
      .then((r) => { setData(r.data || []); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load MITRE techniques."))
      .finally(() => setLoading(false));
  }, [tactic]);

  useEffect(() => { load(); }, [load]);

  const filtered = data.filter((t) => {
    if (!search) return true;
    const q = search.toLowerCase();
    return (
      (t.technique_id || "").toLowerCase().includes(q) ||
      (t.name         || "").toLowerCase().includes(q) ||
      (t.tactic       || "").toLowerCase().includes(q)
    );
  });

  return (
    <AdminLayout>
      <AddTechniqueModal open={showAdd} onClose={() => setShowAdd(false)} onAdded={load} />

      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Threat Intelligence"
          title="MITRE ATT&CK Techniques"
          subtitle={`${data.length} technique${data.length !== 1 ? "s" : ""}`}
          actions={
            <button className="portal-button portal-button--primary" onClick={() => setShowAdd(true)}>
              + Add technique
            </button>
          }
        />

        <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
          <SearchBar value={search} onChange={setSearch} placeholder="Search ID, name, tactic…" />
          <FilterSelect value={tactic} onChange={setTactic} options={TACTIC_OPTS} placeholder="Tactic" />
          <button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>
            Refresh
          </button>
        </div>

        {loading ? <LoadingState /> :
         error   ? <ErrorState label="Could not load techniques." detail={error} onRetry={load} /> :
         filtered.length === 0 ? (
           <EmptyState
             label="No techniques found."
             detail={data.length === 0 ? "Add techniques manually or import from MITRE." : "Try clearing filters."}
           />
         ) : (
           <Panel>
             <DataTable
               rowKey="technique_id"
               rows={filtered}
               columns={[
                 {
                   key: "technique_id",
                   label: "ID",
                   render: (v, row) => <MitreTechniqueBadge techniqueId={v} tactic={row.tactic} />,
                 },
                 { key: "name",        label: "Name",        render: (v) => v || "—" },
                 { key: "tactic",      label: "Tactic",      render: (v) => v || "—" },
                 {
                   key: "url",
                   label: "Reference",
                   render: (v) => v
                     ? <a href={v} target="_blank" rel="noopener noreferrer" style={{ fontSize: ".82rem" }}>MITRE ↗</a>
                     : "—",
                 },
                 { key: "description", label: "Description", render: (v) => v ? v.slice(0, 80) + (v.length > 80 ? "…" : "") : "—" },
                 { key: "created_at",  label: "Added",       render: fdt },
               ]}
             />
           </Panel>
         )}
      </div>
    </AdminLayout>
  );
}
