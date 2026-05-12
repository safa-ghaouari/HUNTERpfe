import React, { useEffect, useState } from "react";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DataTable, EmptyState, ErrorState, FilterSelect, FormField, FormInput,
  FormSelect, LoadingState, Modal, Panel, PortalPageHeader, SearchBar,
  StatusPill, useToast,
} from "../../../components/PortalShell";
import ConnectorTypeBadge from "../../../components/connectors/ConnectorTypeBadge";
import { connectors } from "../../../services/connectorsApi";

const CATEGORY_OPTS_CREATE = [
  { value: "SIEM",                    label: "SIEM" },
  { value: "EDR/XDR",                 label: "EDR / XDR" },
  { value: "Vulnerability Scanner",   label: "Vulnerability Scanner" },
  { value: "Firewall / Network Security", label: "Firewall / Network Security" },
  { value: "Generic REST API",        label: "Generic REST API" },
  { value: "Other",                   label: "Other" },
];

const AUTH_TYPE_OPTS = [
  { value: "API_KEY_HEADER",             label: "API Key Header" },
  { value: "BEARER_TOKEN",              label: "Bearer Token" },
  { value: "BASIC_AUTH",                label: "Basic Auth (username/password)" },
  { value: "OAUTH2_CLIENT_CREDENTIALS", label: "OAuth2 Client Credentials" },
  { value: "CUSTOM_HEADERS",            label: "Custom Headers" },
  { value: "NO_AUTH",                   label: "No authentication" },
  { value: "CUSTOM",                    label: "Custom / mixed" },
];

const HUNTER_FIELDS = [
  "hostname", "ip_address", "source_ip", "destination_ip",
  "source_port", "destination_port", "severity", "message",
  "event_time", "cve", "asset_ip", "action",
];
const HUNTER_FIELD_OPTS = HUNTER_FIELDS.map((f) => ({ value: f, label: f }));

// ── Create / Edit template modal ──────────────────────────────────────────────

const STEPS = ["General", "Auth", "Endpoints", "Mappings", "Review"];

function emptyEndpoint() { return { name: "", method: "GET", path: "/", data_type: "alerts" }; }
function emptyMapping()  { return { source_field: "", target_field: HUNTER_FIELDS[0] }; }

function TemplateModal({ existing, onClose, onSaved }) {
  const toast = useToast();
  const [step, setStep]     = useState(0);
  const [saving, setSaving] = useState(false);
  const [error, setError]   = useState("");

  // Step 0 — general
  const [tplName, setTplName]       = useState(existing?.name || "");
  const [vendor, setVendor]         = useState(existing?.vendor || "");
  const [category, setCategory]     = useState(existing?.category || "Generic REST API");
  const [description, setDesc]      = useState(existing?.description || "");
  const [dataTypes, setDataTypes]   = useState((existing?.supported_data_types || []).join(", "));
  // Step 1 — auth
  const [authType, setAuthType]     = useState(existing?.auth_type || "API_KEY_HEADER");
  // Step 2 — endpoints
  const [endpoints, setEndpoints]   = useState([emptyEndpoint()]);
  // Step 3 — mappings
  const [mappings, setMappings]     = useState([emptyMapping()]);

  function addEndpoint() { setEndpoints((p) => [...p, emptyEndpoint()]); }
  function removeEndpoint(i) { setEndpoints((p) => p.filter((_, idx) => idx !== i)); }
  function setEp(i, field, val) { setEndpoints((p) => p.map((e, idx) => idx === i ? { ...e, [field]: val } : e)); }

  function addMapping() { setMappings((p) => [...p, emptyMapping()]); }
  function removeMapping(i) { setMappings((p) => p.filter((_, idx) => idx !== i)); }
  function setMap(i, field, val) { setMappings((p) => p.map((m, idx) => idx === i ? { ...m, [field]: val } : m)); }

  async function handleSave() {
    if (!tplName.trim()) { setError("Template name is required."); setStep(0); return; }
    setSaving(true);
    setError("");
    try {
      const payload = {
        name: tplName.trim(),
        vendor: vendor.trim() || undefined,
        category,
        description: description.trim() || undefined,
        auth_type: authType,
        supported_auth_types: [authType],
        supported_data_types: dataTypes.split(",").map((s) => s.trim()).filter(Boolean),
        is_builtin: false,
      };

      let template;
      if (existing) {
        template = (await connectors.updateTemplate(existing.id, payload)).data;
      } else {
        template = (await connectors.createTemplate(payload)).data;
      }

      // Create endpoints
      for (const ep of endpoints.filter((e) => e.path && e.path !== "/")) {
        await connectors.createTemplateEndpoint(template.id, {
          name: ep.name || undefined,
          method: ep.method,
          path: ep.path,
          data_type: ep.data_type,
        });
      }

      // Create mappings
      for (const mp of mappings.filter((m) => m.source_field && m.target_field)) {
        await connectors.createTemplateMapping(template.id, {
          source_field: mp.source_field,
          target_field: mp.target_field,
        });
      }

      toast(existing ? "Template updated." : "Template created.", "success");
      onSaved(template);
    } catch (err) {
      const msg = err.response?.data?.detail || "Failed to save template.";
      setError(typeof msg === "string" ? msg : JSON.stringify(msg));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal title={existing ? "Edit Template" : "Create Custom Template"} onClose={onClose} size="lg">
      {/* Step indicator */}
      <div style={{ display: "flex", gap: ".3rem", flexWrap: "wrap", marginBottom: "1.5rem" }}>
        {STEPS.map((label, i) => (
          <span
            key={i}
            style={{
              padding: ".3rem .8rem", borderRadius: "2rem", fontSize: ".82rem",
              fontWeight: i === step ? 700 : 400, cursor: i < step ? "pointer" : "default",
              background: i < step ? "var(--success, #22c55e)" : i === step ? "var(--teal, #0d9488)" : "var(--surface-2, #1e293b)",
              color: i <= step ? "#fff" : "var(--text-2, #94a3b8)",
            }}
            onClick={() => { if (i < step) setStep(i); }}
          >
            {i < step ? `✓ ${label}` : `${i + 1}. ${label}`}
          </span>
        ))}
      </div>

      {error && <div className="login-error" style={{ marginBottom: "1rem" }}>{error}</div>}

      {/* Step 0 — General */}
      {step === 0 && (
        <>
          <FormField label="Template name" required>
            <FormInput value={tplName} onChange={setTplName} placeholder="e.g. Sophos XDR" />
          </FormField>
          <FormField label="Vendor">
            <FormInput value={vendor} onChange={setVendor} placeholder="e.g. Sophos" />
          </FormField>
          <FormField label="Category" required>
            <FormSelect value={category} onChange={setCategory} options={CATEGORY_OPTS_CREATE} />
          </FormField>
          <FormField label="Description">
            <FormInput value={description} onChange={setDesc} placeholder="Brief description" />
          </FormField>
          <FormField label="Supported data types" hint="Comma-separated, e.g. alerts, logs, assets">
            <FormInput value={dataTypes} onChange={setDataTypes} placeholder="alerts, logs, assets" />
          </FormField>
        </>
      )}

      {/* Step 1 — Auth */}
      {step === 1 && (
        <>
          <FormField label="Authentication type" required>
            <FormSelect value={authType} onChange={setAuthType} options={AUTH_TYPE_OPTS} />
          </FormField>
          <div style={{ marginTop: ".5rem", fontSize: ".86rem", color: "var(--text-2)", lineHeight: 1.6 }}>
            {authType === "API_KEY_HEADER"             && "HUNTER will send the API key in a request header."}
            {authType === "BEARER_TOKEN"               && "HUNTER will send a Bearer token in the Authorization header."}
            {authType === "BASIC_AUTH"                 && "HUNTER will use username and password (HTTP Basic Auth)."}
            {authType === "OAUTH2_CLIENT_CREDENTIALS"  && "HUNTER will request an access token using client_id and client_secret."}
            {authType === "CUSTOM_HEADERS"             && "HUNTER will send arbitrary headers as configured."}
            {authType === "NO_AUTH"                    && "No authentication required."}
            {authType === "CUSTOM"                     && "Authentication is handled by the connector implementation."}
          </div>
        </>
      )}

      {/* Step 2 — Endpoints */}
      {step === 2 && (
        <>
          <div style={{ marginBottom: ".75rem", fontSize: ".86rem", color: "var(--text-2)" }}>
            Define the REST API endpoints HUNTER will call to collect data.
          </div>
          {endpoints.map((ep, i) => (
            <div key={i} style={{ border: "1px solid var(--border)", borderRadius: ".5rem", padding: ".75rem", marginBottom: ".75rem" }}>
              <div style={{ display: "grid", gridTemplateColumns: "80px 1fr 1fr 1fr", gap: ".5rem", alignItems: "end" }}>
                <FormField label="Method">
                  <FormSelect value={ep.method} onChange={(v) => setEp(i, "method", v)}
                    options={["GET","POST","PUT","DELETE"].map((m) => ({ value: m, label: m }))} />
                </FormField>
                <FormField label="Path" required>
                  <FormInput value={ep.path} onChange={(v) => setEp(i, "path", v)} placeholder="/api/alerts" />
                </FormField>
                <FormField label="Data type">
                  <FormInput value={ep.data_type} onChange={(v) => setEp(i, "data_type", v)} placeholder="alerts" />
                </FormField>
                <FormField label="Name (optional)">
                  <FormInput value={ep.name} onChange={(v) => setEp(i, "name", v)} placeholder="Get alerts" />
                </FormField>
              </div>
              {endpoints.length > 1 && (
                <button className="portal-button portal-button--secondary portal-button--sm"
                  style={{ marginTop: ".25rem" }} onClick={() => removeEndpoint(i)}>
                  Remove
                </button>
              )}
            </div>
          ))}
          <button className="portal-button portal-button--secondary portal-button--sm" onClick={addEndpoint}>
            + Add endpoint
          </button>
        </>
      )}

      {/* Step 3 — Mappings */}
      {step === 3 && (
        <>
          <div style={{ marginBottom: ".75rem", fontSize: ".86rem", color: "var(--text-2)" }}>
            Map source fields from the tool's API response to HUNTER standard fields.
          </div>
          {mappings.map((mp, i) => (
            <div key={i} style={{ display: "grid", gridTemplateColumns: "1fr 1fr auto", gap: ".5rem", marginBottom: ".5rem", alignItems: "end" }}>
              <FormField label="Source field">
                <FormInput value={mp.source_field} onChange={(v) => setMap(i, "source_field", v)} placeholder="e.g. device_name" />
              </FormField>
              <FormField label="HUNTER field">
                <FormSelect value={mp.target_field} onChange={(v) => setMap(i, "target_field", v)} options={HUNTER_FIELD_OPTS} />
              </FormField>
              {mappings.length > 1 && (
                <button className="portal-button portal-button--secondary portal-button--sm"
                  style={{ marginBottom: ".25rem" }} onClick={() => removeMapping(i)}>
                  ×
                </button>
              )}
            </div>
          ))}
          <button className="portal-button portal-button--secondary portal-button--sm" onClick={addMapping}>
            + Add mapping
          </button>
        </>
      )}

      {/* Step 4 — Review */}
      {step === 4 && (
        <Panel title="Summary">
          <div className="detail-section" style={{ fontSize: ".9rem" }}>
            <div><strong>Name:</strong> {tplName}</div>
            <div><strong>Vendor:</strong> {vendor || "—"}</div>
            <div><strong>Category:</strong> {category}</div>
            <div><strong>Auth type:</strong> {authType}</div>
            <div><strong>Data types:</strong> {dataTypes || "—"}</div>
            <div><strong>Endpoints:</strong> {endpoints.filter((e) => e.path !== "/").length}</div>
            <div><strong>Mappings:</strong> {mappings.filter((m) => m.source_field).length}</div>
          </div>
        </Panel>
      )}

      {/* Navigation */}
      <div className="modal-footer" style={{ marginTop: "1.5rem" }}>
        {step > 0 && (
          <button className="portal-button portal-button--secondary" onClick={() => setStep((s) => s - 1)}>
            ← Back
          </button>
        )}
        {step < STEPS.length - 1 && (
          <button className="portal-button portal-button--primary" onClick={() => setStep((s) => s + 1)}>
            Next →
          </button>
        )}
        {step === STEPS.length - 1 && (
          <button className="portal-button portal-button--primary" onClick={handleSave} disabled={saving}>
            {saving ? "Saving…" : existing ? "Update template" : "Create template"}
          </button>
        )}
        <button className="portal-button portal-button--secondary" onClick={onClose}>
          Cancel
        </button>
      </div>
    </Modal>
  );
}

// ── Main page ─────────────────────────────────────────────────────────────────

export default function ConnectorTemplatesPage() {
  const toast = useToast();
  const [templates, setTemplates] = useState([]);
  const [loading, setLoading]     = useState(true);
  const [error, setError]         = useState("");
  const [search, setSearch]       = useState("");
  const [catFilter, setCatFilter] = useState("");
  const [builtinFilter, setBuiltinFilter] = useState("");
  const [showCreate, setShowCreate] = useState(false);
  const [editTarget, setEditTarget] = useState(null);

  function load() {
    setLoading(true);
    connectors.listTemplates()
      .then((r) => { setTemplates(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load templates."))
      .finally(() => setLoading(false));
  }

  useEffect(() => { load(); }, []);

  async function handleDelete(template) {
    if (!window.confirm(`Delete custom template "${template.name}"?`)) return;
    try {
      await connectors.deleteTemplate(template.id);
      setTemplates((prev) => prev.filter((t) => t.id !== template.id));
      toast("Template deleted.", "success");
    } catch (err) {
      toast(err.response?.data?.detail || "Failed to delete template.", "error");
    }
  }

  function handleSaved(tpl) {
    setTemplates((prev) => {
      const idx = prev.findIndex((t) => t.id === tpl.id);
      if (idx >= 0) {
        const next = [...prev];
        next[idx] = tpl;
        return next;
      }
      return [...prev, tpl];
    });
    setShowCreate(false);
    setEditTarget(null);
  }

  const cats = [...new Set(templates.map((t) => t.category).filter(Boolean))].sort();
  const catOpts = [{ value: "", label: "All categories" }, ...cats.map((c) => ({ value: c, label: c }))];
  const builtinOpts = [
    { value: "",       label: "All templates" },
    { value: "true",   label: "Built-in" },
    { value: "false",  label: "Custom" },
  ];

  const filtered = templates.filter((t) => {
    if (catFilter && t.category !== catFilter) return false;
    if (builtinFilter !== "") {
      if (builtinFilter === "true" && !t.is_builtin)  return false;
      if (builtinFilter === "false" && t.is_builtin)  return false;
    }
    if (search) {
      const q = search.toLowerCase();
      return (
        t.name.toLowerCase().includes(q) ||
        (t.category || "").toLowerCase().includes(q) ||
        (t.vendor || "").toLowerCase().includes(q) ||
        (t.description || "").toLowerCase().includes(q)
      );
    }
    return true;
  });

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Connectors"
          title="Connector templates"
          subtitle="Browse, create, and manage connector templates"
          actions={
            <button className="portal-button portal-button--primary" onClick={() => setShowCreate(true)}>
              + Create template
            </button>
          }
        />

        <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
          <SearchBar value={search} onChange={setSearch} placeholder="Search templates…" />
          <FilterSelect value={catFilter} onChange={setCatFilter} options={catOpts} placeholder="Category" />
          <FilterSelect value={builtinFilter} onChange={setBuiltinFilter} options={builtinOpts} placeholder="Type" />
        </div>

        {loading ? <LoadingState /> :
         error   ? <ErrorState label="Could not load templates." detail={error} onRetry={load} /> :
         filtered.length === 0 ? (
           <EmptyState label="No templates found." detail="Try clearing your filters or create a custom template." />
         ) : (
           <Panel>
             <DataTable
               rowKey="id"
               rows={filtered}
               columns={[
                 { key: "name",      label: "Template" },
                 { key: "vendor",    label: "Vendor",   render: (v) => v || "—" },
                 { key: "category",  label: "Category", render: (v) => v || "—" },
                 { key: "auth_type", label: "Auth",     render: (v) => v || "—" },
                 { key: "_type",     label: "Type",     render: (_, row) => (
                   <StatusPill tone={row.is_builtin ? "success" : "warning"}>
                     {row.is_builtin ? "Built-in" : "Custom"}
                   </StatusPill>
                 )},
                 { key: "_actions",  label: "",         render: (_, row) => (
                   !row.is_builtin && (
                     <div style={{ display: "flex", gap: ".4rem" }} onClick={(e) => e.stopPropagation()}>
                       <button
                         className="portal-button portal-button--secondary portal-button--sm"
                         onClick={() => setEditTarget(row)}
                       >
                         Edit
                       </button>
                       <button
                         className="portal-button portal-button--secondary portal-button--sm"
                         style={{ color: "var(--red, #ef4444)" }}
                         onClick={() => handleDelete(row)}
                       >
                         Delete
                       </button>
                     </div>
                   )
                 )},
               ]}
             />
           </Panel>
         )}

        {(showCreate || editTarget) && (
          <TemplateModal
            existing={editTarget || null}
            onClose={() => { setShowCreate(false); setEditTarget(null); }}
            onSaved={handleSaved}
          />
        )}
      </div>
    </AdminLayout>
  );
}
