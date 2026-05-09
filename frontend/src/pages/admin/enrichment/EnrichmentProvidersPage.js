import React, { useCallback, useEffect, useState } from "react";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DataTable, EmptyState, ErrorState, FormField, FormInput, FormSelect,
  LoadingState, Modal, Panel, PortalPageHeader, SearchBar, StatusPill, useToast,
} from "../../../components/PortalShell";
import SecretInput from "../../../components/connectors/SecretInput";
import { enrichment } from "../../../services/enrichmentApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

const PROVIDER_TYPE_OPTS = [
  { value: "",              label: "— Provider type —" },
  { value: "virustotal",    label: "VirusTotal" },
  { value: "abuseipdb",     label: "AbuseIPDB" },
  { value: "shodan",        label: "Shodan" },
  { value: "urlhaus",       label: "URLhaus" },
  { value: "otx",           label: "OTX (AlienVault)" },
  { value: "passivetotal",  label: "PassiveTotal" },
  { value: "cortex",        label: "Cortex" },
];

function ProviderModal({ open, existing, onClose, onSaved }) {
  const toast = useToast();
  const isEdit = Boolean(existing?.id);

  const [name,         setName]         = useState("");
  const [providerType, setProviderType] = useState("");
  const [baseUrl,      setBaseUrl]      = useState("");
  const [apiKey,       setApiKey]       = useState("");
  const [apiKeySaved,  setApiKeySaved]  = useState(false);
  const [enabled,      setEnabled]      = useState(true);
  const [saving,       setSaving]       = useState(false);
  const [error,        setError]        = useState("");

  useEffect(() => {
    if (existing) {
      setName(existing.name || "");
      setProviderType(existing.provider_type || "");
      setBaseUrl(existing.base_url || "");
      setApiKey("");
      setApiKeySaved(Boolean(existing.api_key_configured));
      setEnabled(existing.enabled ?? true);
    } else {
      setName(""); setProviderType(""); setBaseUrl(""); setApiKey("");
      setApiKeySaved(false); setEnabled(true);
    }
    setError("");
  }, [existing, open]);

  async function handleSave() {
    if (!name.trim())        { setError("Name is required."); return; }
    if (!providerType)       { setError("Provider type is required."); return; }

    const payload = { name: name.trim(), provider_type: providerType, enabled };
    if (baseUrl.trim()) payload.base_url = baseUrl.trim();
    if (apiKey.trim())  payload.api_key  = apiKey.trim();

    setSaving(true);
    setError("");
    try {
      if (isEdit) {
        await enrichment.updateProvider(existing.id, payload);
        toast("Provider updated.", "success");
      } else {
        await enrichment.createProvider(payload);
        toast("Provider created.", "success");
      }
      if (apiKey.trim()) setApiKeySaved(true);
      onSaved();
      onClose();
    } catch (err) {
      const detail = err.response?.data?.detail;
      setError(Array.isArray(detail) ? detail.map((d) => d.msg).join("; ") : detail || "Save failed.");
    } finally {
      setSaving(false);
    }
  }

  if (!open) return null;

  const ENABLED_OPTS = [
    { value: "true",  label: "Enabled" },
    { value: "false", label: "Disabled" },
  ];

  return (
    <Modal title={isEdit ? "Edit provider" : "Add enrichment provider"} onClose={onClose}>
      {error && <div className="login-error" style={{ marginBottom: ".75rem" }}>{error}</div>}
      <FormField label="Name" required>
        <FormInput value={name} onChange={setName} placeholder="e.g. VirusTotal primary" />
      </FormField>
      <FormField label="Provider type" required>
        <FormSelect value={providerType} onChange={setProviderType} options={PROVIDER_TYPE_OPTS} />
      </FormField>
      <FormField label="Base URL" hint="Leave blank to use provider default">
        <FormInput value={baseUrl} onChange={setBaseUrl} placeholder="https://www.virustotal.com" />
      </FormField>
      <FormField label="API key" hint="Stored in Vault — never logged">
        <SecretInput
          value={apiKey}
          onChange={setApiKey}
          isSaved={apiKeySaved}
          onReplace={() => setApiKeySaved(false)}
          placeholder="Paste API key…"
        />
      </FormField>
      <FormField label="Status">
        <FormSelect
          value={String(enabled)}
          onChange={(v) => setEnabled(v === "true")}
          options={ENABLED_OPTS}
        />
      </FormField>
      <div style={{ display: "flex", gap: ".5rem", marginTop: ".25rem" }}>
        <button className="portal-button portal-button--primary portal-button--sm" onClick={handleSave} disabled={saving}>
          {saving ? "Saving…" : isEdit ? "Save changes" : "Add provider"}
        </button>
        <button className="portal-button portal-button--secondary portal-button--sm" onClick={onClose}>
          Cancel
        </button>
      </div>
    </Modal>
  );
}

export default function EnrichmentProvidersPage() {
  const [data, setData]       = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [search, setSearch]   = useState("");
  const [editing, setEditing] = useState(null);
  const [showAdd, setShowAdd] = useState(false);

  const load = useCallback(() => {
    setLoading(true);
    enrichment.listProviders()
      .then((r) => { setData(r.data || []); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load providers."))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => { load(); }, [load]);

  const filtered = data.filter((p) => {
    if (!search) return true;
    const q = search.toLowerCase();
    return (
      (p.name          || "").toLowerCase().includes(q) ||
      (p.provider_type || "").toLowerCase().includes(q)
    );
  });

  return (
    <AdminLayout>
      <ProviderModal
        open={showAdd || Boolean(editing)}
        existing={editing}
        onClose={() => { setShowAdd(false); setEditing(null); }}
        onSaved={load}
      />

      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Enrichment"
          title="Enrichment Providers"
          subtitle={`${data.length} provider${data.length !== 1 ? "s" : ""}`}
          actions={
            <button className="portal-button portal-button--primary" onClick={() => setShowAdd(true)}>
              + Add provider
            </button>
          }
        />

        <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
          <SearchBar value={search} onChange={setSearch} placeholder="Search name, type…" />
          <button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>
            Refresh
          </button>
        </div>

        {loading ? <LoadingState /> :
         error   ? <ErrorState label="Could not load providers." detail={error} onRetry={load} /> :
         filtered.length === 0 ? (
           <EmptyState
             label="No enrichment providers."
             detail={data.length === 0 ? "Add a provider to enable observable enrichment." : "Try clearing filters."}
           />
         ) : (
           <Panel>
             <DataTable
               rowKey="id"
               rows={filtered}
               columns={[
                 { key: "name",              label: "Name",          render: (v) => v || "—" },
                 { key: "provider_type",     label: "Type",          render: (v) => v || "—" },
                 {
                   key: "enabled",
                   label: "Status",
                   render: (v) => <StatusPill tone={v ? "success" : "neutral"}>{v ? "Enabled" : "Disabled"}</StatusPill>,
                 },
                 {
                   key: "api_key_configured",
                   label: "API key",
                   render: (v) => (
                     <StatusPill tone={v ? "success" : "neutral"}>
                       {v ? "Vault configured" : "Not configured"}
                     </StatusPill>
                   ),
                 },
                 { key: "base_url",          label: "Base URL",      render: (v) => v || "—" },
                 { key: "updated_at",        label: "Updated",       render: fdt },
                 {
                   key: "id",
                   label: "Actions",
                   render: (id, row) => (
                     <button
                       className="portal-button portal-button--secondary portal-button--sm"
                       onClick={(e) => { e.stopPropagation(); setEditing(row); }}
                     >
                       Edit
                     </button>
                   ),
                 },
               ]}
             />
           </Panel>
         )}
      </div>
    </AdminLayout>
  );
}
