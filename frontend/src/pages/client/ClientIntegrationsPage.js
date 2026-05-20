import React, { useCallback, useEffect, useState } from "react";
import ClientLayout from "../../components/layouts/ClientLayout";
import {
  EmptyState, ErrorState, LoadingState,
  Panel, PortalPageHeader, StatusPill, useToast,
} from "../../components/PortalShell";
import { integrations } from "../../api/integrationsApi";

const CATEGORY_LABELS = {
  xdr: "XDR",
  edr: "EDR",
  siem: "SIEM",
  vulnerability_scanner: "Vulnerability Scanner",
};

function tc(v) {
  return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

// ── Integration form ──────────────────────────────────────────────────────────

function IntegrationForm({ entry, onSave, onCancel }) {
  const { platform, display_name, config_fields, secret_fields, configured, integration } = entry;
  const toast = useToast();

  const initialConfig = integration?.config || {};
  const [config, setConfig] = useState(
    Object.fromEntries(config_fields.map((f) => [f.key, initialConfig[f.key] ?? ""]))
  );
  const [secrets, setSecrets] = useState(
    Object.fromEntries(secret_fields.map((f) => [f.key, ""]))
  );
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState(null);

  const handleSave = async () => {
    setSaving(true);
    const payload = {
      config: Object.fromEntries(
        Object.entries(config).filter(([, v]) => v !== "" && v !== null)
      ),
      secrets: Object.fromEntries(
        Object.entries(secrets).filter(([, v]) => v !== "")
      ),
      is_enabled: true,
    };
    try {
      await integrations.save(platform, payload);
      toast(`${display_name} saved.`, "success");
      onSave();
    } catch (e) {
      toast(e.response?.data?.detail || "Failed to save integration.", "error");
    } finally {
      setSaving(false);
    }
  };

  const handleTest = async () => {
    setTesting(true);
    setTestResult(null);
    try {
      const r = await integrations.test(platform);
      setTestResult({ ok: true, message: r.data.message });
    } catch (e) {
      setTestResult({ ok: false, message: e.response?.data?.detail || "Test failed." });
    } finally {
      setTesting(false);
    }
  };

  const setConfigField = (key, value) =>
    setConfig((prev) => ({ ...prev, [key]: value }));
  const setSecretField = (key, value) =>
    setSecrets((prev) => ({ ...prev, [key]: value }));

  const renderField = (field, value, onChange) => {
    const base = {
      className: "portal-input",
      style: { width: "100%", marginBottom: ".5rem" },
      placeholder: field.placeholder || "",
    };
    if (field.type === "select") {
      return (
        <select
          key={field.key}
          {...base}
          value={value}
          onChange={(e) => onChange(field.key, e.target.value)}
        >
          <option value="">Select…</option>
          {(field.options || []).map((opt) => (
            <option key={opt} value={opt}>{opt}</option>
          ))}
        </select>
      );
    }
    if (field.type === "boolean") {
      return (
        <label key={field.key} style={{ display: "flex", alignItems: "center", gap: ".5rem", marginBottom: ".5rem" }}>
          <input
            type="checkbox"
            checked={value === true || value === "true"}
            onChange={(e) => onChange(field.key, e.target.checked)}
          />
          {field.label}
        </label>
      );
    }
    const htmlType =
      field.type === "password" ? "password" :
      field.type === "url"      ? "url" :
                                  "text";
    return (
      <input
        key={field.key}
        {...base}
        type={htmlType}
        value={value}
        onChange={(e) => onChange(field.key, e.target.value)}
      />
    );
  };

  const renderHelp = (field) =>
    field.help_text ? (
      <div style={{ fontSize: ".72rem", opacity: .55, marginTop: "-.35rem", marginBottom: ".5rem" }}>
        {field.help_text}
      </div>
    ) : null;

  return (
    <div style={{ padding: "1.25rem" }}>
      <h3 style={{ margin: "0 0 1rem" }}>{display_name}</h3>

      {config_fields.length > 0 && (
        <>
          <p style={{ fontSize: ".8rem", fontWeight: 600, textTransform: "uppercase", opacity: .6, margin: "0 0 .5rem" }}>
            Configuration
          </p>
          {config_fields.map((field) => (
            <div key={field.key}>
              <label className="portal-label">
                {field.label}{field.required && <span style={{ color: "var(--tone-critical)" }}> *</span>}
              </label>
              {renderField(field, config[field.key] ?? "", setConfigField)}
              {renderHelp(field)}
            </div>
          ))}
        </>
      )}

      {secret_fields.length > 0 && (
        <>
          <p style={{ fontSize: ".8rem", fontWeight: 600, textTransform: "uppercase", opacity: .6, margin: "1rem 0 .5rem" }}>
            Credentials — stored securely in Vault, never displayed
          </p>
          {secret_fields.map((field) => (
            <div key={field.key}>
              <label className="portal-label">
                {field.label}{field.required && !integration && <span style={{ color: "var(--tone-critical)" }}> *</span>}
                {integration && <span style={{ opacity: .5 }}> (leave blank to keep existing)</span>}
              </label>
              {renderField(field, secrets[field.key] ?? "", setSecretField)}
            </div>
          ))}
        </>
      )}

      {testResult && (
        <div style={{
          padding: ".75rem",
          borderRadius: "6px",
          marginBottom: ".75rem",
          background: testResult.ok ? "var(--tone-success-bg)" : "var(--tone-critical-bg)",
          color: testResult.ok ? "var(--tone-success)" : "var(--tone-critical)",
          fontSize: ".85rem",
        }}>
          {testResult.message}
        </div>
      )}

      <div style={{ display: "flex", gap: ".5rem", marginTop: "1rem", flexWrap: "wrap" }}>
        <button
          className="portal-button portal-button--primary"
          onClick={handleSave}
          disabled={saving}
        >
          {saving ? "Saving…" : "Save Integration"}
        </button>
        {configured && (
          <button
            className="portal-button portal-button--secondary"
            onClick={handleTest}
            disabled={testing}
            title="Validates against live Secureworks OAuth + GraphQL using the saved credentials."
          >
            {testing ? "Testing…" : "Test Connection"}
          </button>
        )}
        <button className="portal-button portal-button--ghost" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </div>
  );
}

// ── Integration card ──────────────────────────────────────────────────────────

function IntegrationCard({ entry, onConfigure, onDisable, onTested }) {
  const { platform, display_name, category, description, configured, integration } = entry;
  const toast = useToast();
  const [disabling, setDisabling] = useState(false);
  const [testing, setTesting] = useState(false);

  const handleDisable = async () => {
    if (!window.confirm(`Disconnect ${display_name}? Stored credentials will be deleted from Vault.`)) return;
    setDisabling(true);
    try {
      await integrations.remove(platform);
      toast(`${display_name} disconnected.`, "success");
      onDisable();
    } catch (e) {
      toast(e.response?.data?.detail || "Failed to disconnect.", "error");
    } finally {
      setDisabling(false);
    }
  };

  const handleTest = async () => {
    setTesting(true);
    try {
      const r = await integrations.test(platform);
      if (r.data.status === "ok") {
        toast(r.data.message || `${display_name} connection OK.`, "success");
      } else {
        toast(r.data.message || `${display_name} test failed.`, "error");
      }
      onTested && onTested();
    } catch (e) {
      toast(e.response?.data?.detail || `${display_name} test failed.`, "error");
    } finally {
      setTesting(false);
    }
  };

  const statusTone = (s) => ({ ok: "success", error: "critical", unknown: "warning", unconfigured: "neutral" }[s] || "neutral");

  return (
    <div style={{
      border: "1px solid var(--border)",
      borderRadius: "10px",
      padding: "1.25rem",
      display: "flex",
      flexDirection: "column",
      gap: ".75rem",
      background: "var(--surface)",
    }}>
      <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", gap: ".5rem" }}>
        <div>
          <div style={{ fontWeight: 600, fontSize: "1rem" }}>{display_name}</div>
          <div style={{ fontSize: ".78rem", opacity: .55, marginTop: ".15rem" }}>
            {CATEGORY_LABELS[category] || tc(category)}
          </div>
        </div>
        {configured ? (
          <StatusPill tone={statusTone(integration?.status)}>
            {tc(integration?.status || "unknown")}
          </StatusPill>
        ) : (
          <StatusPill tone="neutral">Not configured</StatusPill>
        )}
      </div>

      <p style={{ fontSize: ".85rem", opacity: .7, margin: 0, lineHeight: 1.5 }}>
        {description}
      </p>

      {integration?.last_error && (
        <div style={{
          fontSize: ".75rem",
          padding: ".4rem .55rem",
          borderRadius: 4,
          background: "var(--tone-critical-bg)",
          color: "var(--tone-critical)",
        }}>
          Last error: {integration.last_error}
        </div>
      )}

      <div style={{ display: "flex", gap: ".5rem", marginTop: "auto", flexWrap: "wrap" }}>
        <button
          className="portal-button portal-button--primary portal-button--sm"
          onClick={() => onConfigure(entry)}
        >
          {configured ? "Edit" : "Configure"}
        </button>
        {configured && (
          <button
            className="portal-button portal-button--secondary portal-button--sm"
            onClick={handleTest}
            disabled={testing}
            title="Validates against live Secureworks OAuth + GraphQL."
          >
            {testing ? "Testing…" : "Test"}
          </button>
        )}
        {configured && (
          <button
            className="portal-button portal-button--ghost portal-button--sm"
            onClick={handleDisable}
            disabled={disabling}
            style={{ color: "var(--tone-critical)" }}
          >
            {disabling ? "Disconnecting…" : "Disconnect"}
          </button>
        )}
      </div>
    </div>
  );
}

// ── Main page ─────────────────────────────────────────────────────────────────

export default function ClientIntegrationsPage() {
  const [data, setData]           = useState([]);
  const [loading, setLoading]     = useState(true);
  const [error, setError]         = useState("");
  const [configuring, setConfiguring] = useState(null);
  const [filter, setFilter]       = useState("all");

  const load = useCallback(() => {
    setLoading(true);
    integrations.list()
      .then((r) => { setData(r.data || []); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load integrations."))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => { load(); }, [load]);

  const categories = ["all", ...new Set(data.map((d) => d.category))];
  const filtered = filter === "all" ? data : data.filter((d) => d.category === filter);
  const configuredCount = data.filter((d) => d.configured).length;

  if (loading) return <ClientLayout><div className="portal-page-grid"><LoadingState /></div></ClientLayout>;
  if (error)   return <ClientLayout><div className="portal-page-grid"><ErrorState label="Could not load integrations." detail={error} onRetry={load} /></div></ClientLayout>;

  return (
    <ClientLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Security Tools"
          title="Integrations"
          subtitle={`${configuredCount} of ${data.length} platform${data.length !== 1 ? "s" : ""} connected`}
        />

        {configuring ? (
          <Panel>
            <IntegrationForm
              entry={configuring}
              onSave={() => { setConfiguring(null); load(); }}
              onCancel={() => setConfiguring(null)}
            />
          </Panel>
        ) : (
          <>
            {categories.length > 2 && (
              <div style={{ display: "flex", gap: ".5rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
                {categories.map((cat) => (
                  <button
                    key={cat}
                    className={`portal-button portal-button--sm ${filter === cat ? "portal-button--primary" : "portal-button--secondary"}`}
                    onClick={() => setFilter(cat)}
                  >
                    {cat === "all" ? "All" : CATEGORY_LABELS[cat] || tc(cat)}
                  </button>
                ))}
              </div>
            )}

            {filtered.length === 0 ? (
              <EmptyState label="No integrations available." />
            ) : (
              <div style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fill, minmax(280px, 1fr))",
                gap: "1rem",
              }}>
                {filtered.map((entry) => (
                  <IntegrationCard
                    key={entry.platform}
                    entry={entry}
                    onConfigure={setConfiguring}
                    onDisable={load}
                    onTested={load}
                  />
                ))}
              </div>
            )}
          </>
        )}
      </div>
    </ClientLayout>
  );
}
