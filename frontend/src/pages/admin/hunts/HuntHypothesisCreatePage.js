import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  FormField, FormInput, FormSelect, FormTextarea,
  LoadingState, Panel, PortalPageHeader,
} from "../../../components/PortalShell";
import { hypotheses } from "../../../services/hypothesisApi";
import { clients } from "../../../services/clientsApi";

const SEVERITY_OPTS = [
  { value: "critical", label: "Critical" },
  { value: "high",     label: "High" },
  { value: "medium",   label: "Medium" },
  { value: "low",      label: "Low" },
];

const CATEGORY_OPTS = [
  { value: "brute_force",      label: "Brute Force" },
  { value: "credential_access",label: "Credential Access" },
  { value: "lateral_movement", label: "Lateral Movement" },
  { value: "persistence",      label: "Persistence" },
  { value: "execution",        label: "Execution" },
  { value: "initial_access",   label: "Initial Access" },
  { value: "exfiltration",     label: "Exfiltration" },
  { value: "defense_evasion",  label: "Defense Evasion" },
  { value: "discovery",        label: "Discovery" },
  { value: "c2",               label: "Command & Control" },
  { value: "impact",           label: "Impact" },
  { value: "other",            label: "Other" },
];

export default function HuntHypothesisCreatePage() {
  const navigate = useNavigate();

  const [mitreTechniques,  setMitreTechniques]  = useState([]);
  const [observableTypes,  setObservableTypes]  = useState([]);
  const [clientList,       setClientList]       = useState([]);
  const [loading,          setLoading]          = useState(true);

  // Form state
  const [attackName,       setAttackName]       = useState("");
  const [mitreId,          setMitreId]          = useState("");
  const [mitreTactic,      setMitreTactic]      = useState("");
  const [observableType,   setObservableType]   = useState("");
  const [description,      setDescription]      = useState("");
  const [clientId,         setClientId]         = useState("");
  const [severity,         setSeverity]         = useState("high");
  const [category,         setCategory]         = useState("other");

  const [saving,           setSaving]           = useState(false);
  const [saveError,        setSaveError]        = useState("");

  useEffect(() => {
    Promise.all([
      hypotheses.mitreTechniques(),
      hypotheses.observableTypes(),
      clients.list(),
    ])
      .then(([mitreRes, obsRes, clientRes]) => {
        setMitreTechniques(mitreRes.data || []);
        setObservableTypes(obsRes.data || []);
        setClientList(clientRes.data || []);
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  // When analyst picks a MITRE technique, auto-fill tactic and category
  function handleMitreChange(value) {
    setMitreId(value);
    const match = mitreTechniques.find((t) => t.id === value);
    if (match) {
      setMitreTactic(match.tactic);
      // Map tactic → category
      const tacticMap = {
        "Credential Access": "credential_access",
        "Lateral Movement":  "lateral_movement",
        "Persistence":       "persistence",
        "Execution":         "execution",
        "Initial Access":    "initial_access",
        "Exfiltration":      "exfiltration",
        "Defense Evasion":   "defense_evasion",
        "Discovery":         "discovery",
        "Command and Control": "c2",
        "Impact":            "impact",
      };
      setCategory(tacticMap[match.tactic] || "other");
    }
  }

  const mitreTechniqueOpts = [
    { value: "", label: "— Select MITRE technique —" },
    ...mitreTechniques.map((t) => ({
      value: t.id,
      label: `${t.id} — ${t.name}`,
    })),
  ];

  const observableTypeOpts = [
    { value: "", label: "— Select observable type —" },
    ...observableTypes.map((t) => ({ value: t, label: t.replace(/_/g, " ") })),
  ];

  const clientOpts = [
    { value: "", label: "— Platform-wide (all clients) —" },
    ...clientList.map((c) => ({ value: c.id, label: c.name })),
  ];

  async function handleSubmit(e) {
    e.preventDefault();
    setSaveError("");

    if (!attackName.trim()) { setSaveError("Attack name is required."); return; }
    if (!mitreId)            { setSaveError("MITRE technique is required."); return; }
    if (!description.trim()) { setSaveError("Description is required."); return; }

    const payload = {
      attack_name:        attackName.trim(),
      mitre_technique_id: mitreId,
      mitre_tactic:       mitreTactic,
      observable_type:    observableType || null,
      description:        description.trim(),
      attack_category:    category,
      severity_hint:      severity,
      client_id:          clientId || null,
      observable_types:   observableType ? [observableType] : [],
      search_keywords:    [],
    };

    setSaving(true);
    try {
      await hypotheses.create(payload);
      navigate("/admin/hunts/hypotheses");
    } catch (err) {
      const detail = err.response?.data?.detail;
      setSaveError(
        typeof detail === "string" ? detail : "Failed to save hypothesis."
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
        <PortalPageHeader
          eyebrow="Hypotheses"
          title="Create Hunt Hypothesis"
          subtitle="Define what attack is suspected before starting the hunt"
          actions={
            <button
              className="portal-button portal-button--secondary"
              onClick={() => navigate("/admin/hunts/hypotheses")}
            >
              ← Back to library
            </button>
          }
        />

        <form onSubmit={handleSubmit} style={{ maxWidth: 680 }}>
          {saveError && (
            <div className="login-error" style={{ marginBottom: "1.25rem" }}>{saveError}</div>
          )}

          <Panel title="Attack definition">
            <FormField label="Attack name" required hint='e.g. "FTP Brute Force", "LSASS Dump via Mimikatz"'>
              <FormInput
                value={attackName}
                onChange={setAttackName}
                placeholder="Describe the suspected attack in a few words"
              />
            </FormField>

            <FormField
              label="MITRE ATT&CK technique"
              required
              hint="Select the technique — tactic and category fill automatically"
            >
              <FormSelect
                value={mitreId}
                onChange={handleMitreChange}
                options={mitreTechniqueOpts}
              />
            </FormField>

            {mitreTactic && (
              <div style={{
                padding: ".55rem .85rem", borderRadius: 7, fontSize: ".8rem",
                background: "var(--surface-2)", color: "var(--text-2)",
                marginTop: "-.25rem",
              }}>
                Tactic: <strong style={{ color: "var(--text-1)" }}>{mitreTactic}</strong>
                &nbsp;·&nbsp; Category: <strong style={{ color: "var(--text-1)" }}>
                  {CATEGORY_OPTS.find((c) => c.value === category)?.label || category}
                </strong>
              </div>
            )}

            <FormField
              label="Observable type"
              hint="What type of logs or data should the hunt search in"
            >
              <FormSelect
                value={observableType}
                onChange={setObservableType}
                options={observableTypeOpts}
              />
            </FormField>

            <FormField
              label="Description"
              required
              hint="What to look for, indicators of compromise, and why this attack matters"
            >
              <FormTextarea
                value={description}
                onChange={setDescription}
                placeholder='e.g. "Search for repeated failed FTP login attempts from the same source IP. Indicators: >10 failures in 60s, followed by a successful login."'
                rows={5}
              />
            </FormField>
          </Panel>

          <Panel title="Scope & severity">
            <FormField
              label="Client scope"
              hint="Limit this hypothesis to one client, or leave blank for platform-wide use"
            >
              <FormSelect value={clientId} onChange={setClientId} options={clientOpts} />
            </FormField>

            <FormField label="Expected severity">
              <FormSelect value={severity} onChange={setSeverity} options={SEVERITY_OPTS} />
            </FormField>
          </Panel>

          <Panel title="How this hypothesis drives the hunt">
            <div style={{ fontSize: ".85rem", color: "var(--text-2)", lineHeight: 1.7 }}>
              <p style={{ margin: "0 0 .4rem" }}>
                When a hunt is started from this hypothesis, HUNTER will:
              </p>
              <ol style={{ margin: 0, paddingLeft: "1.2rem" }}>
                <li>Use <strong>{attackName || "the attack name"}</strong> as the hunt theme</li>
                <li>Focus IoC extraction on <strong>{observableType ? observableType.replace(/_/g, " ") : "the selected observable type"}</strong></li>
                <li>Map all findings to <strong>{mitreId || "the selected MITRE technique"}</strong></li>
                <li>Pass the hypothesis to the query builder that generates platform-native queries (Wazuh, Secureworks, etc.)</li>
              </ol>
            </div>
          </Panel>

          <div style={{ display: "flex", gap: ".75rem", marginTop: ".5rem" }}>
            <button
              className="portal-button portal-button--primary"
              type="submit"
              disabled={saving}
            >
              {saving ? "Saving…" : "Save hypothesis"}
            </button>
            <button
              className="portal-button portal-button--secondary"
              type="button"
              onClick={() => navigate("/admin/hunts/hypotheses")}
            >
              Cancel
            </button>
          </div>
        </form>
      </div>
    </AdminLayout>
  );
}
