import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  FormField, FormInput, FormSelect, FormTextarea, Panel, PortalPageHeader, StatusPill,
} from "../../../components/PortalShell";
import { clients } from "../../../services/clientsApi";
import { connectors as connectorsApi } from "../../../services/connectorsApi";

// ── Constants ──────────────────────────────────────────────────────────────────

const STEPS = [
  { id: 1, label: "Client Info" },
  { id: 2, label: "Access Method" },
  { id: 3, label: "Infrastructure" },
  { id: 4, label: "Connectors" },
  { id: 5, label: "Review & Save" },
];

const ACCESS_METHODS = [
  {
    value: "public_api",
    label: "Direct API",
    desc: "Connectors reach the client's tools directly over the internet or a shared network.",
  },
  {
    value: "wireguard",
    label: "WireGuard VPN",
    desc: "HUNTER establishes a WireGuard tunnel to the client's on-premise network before calling any connector API.",
  },
  {
    value: "manual",
    label: "Manual — Already Connected",
    desc: "Network connectivity has been arranged manually by the network team. No automated probe will run.",
  },
];

const INFRASTRUCTURE_TYPES = [
  { value: "cloud",       label: "Cloud",      desc: "All security tools are cloud-hosted (SaaS, public cloud)." },
  { value: "on_premise",  label: "On-Premise", desc: "Tools run inside the client's private datacenter or network." },
  { value: "hybrid",      label: "Hybrid",     desc: "Mix of cloud-hosted and on-premise tools." },
];

const CONNECTOR_CATALOG = [
  {
    type: "wazuh",
    label: "Wazuh",
    vendor: "Wazuh",
    category: "SIEM",
    desc: "Collect alerts, agents, and vulnerability data from a Wazuh manager.",
    authType: "BASIC_AUTH",
    fields: ["base_url", "username", "password"],
    defaultPort: "55000",
    baseUrlPlaceholder: "https://wazuh-manager:55000",
    baseUrlHint: "Wazuh REST API URL including port (default 55000).",
  },
  {
    type: "fortinet_fortigate",
    label: "Fortinet FortiGate",
    vendor: "Fortinet",
    category: "Firewall",
    desc: "Pull traffic and security logs from a FortiGate firewall via REST API.",
    authType: "API_KEY_HEADER",
    fields: ["base_url", "api_key"],
    defaultPort: "443",
    baseUrlPlaceholder: "https://192.168.1.1",
    baseUrlHint: "FortiGate management IP or hostname. The API token is sent as the Authorization header.",
  },
  {
    type: "openvas_greenbone",
    label: "OpenVAS / Greenbone",
    vendor: "Greenbone",
    category: "Vulnerability Scanner",
    desc: "Import vulnerability findings from an OpenVAS or Greenbone GVM scanner.",
    authType: "BASIC_AUTH",
    fields: ["openvas_host", "openvas_port", "username", "password"],
    defaultPort: "9392",
    baseUrlPlaceholder: null,
    baseUrlHint: null,
  },
  {
    type: "secureworks_taegis",
    label: "Secureworks Taegis XDR",
    vendor: "Secureworks",
    category: "EDR/XDR",
    desc: "Sync alerts, investigations, and entities from Secureworks Taegis XDR.",
    authType: "OAUTH2",
    fields: ["region", "client_id", "client_secret"],
    defaultPort: "443",
    baseUrlPlaceholder: null,
    baseUrlHint: null,
  },
  {
    type: "generic_rest_api",
    label: "Generic REST API",
    vendor: "Generic",
    category: "Custom",
    desc: "Configurable connector for any REST API. You choose the auth method and endpoints.",
    authType: "CUSTOM",
    fields: ["base_url", "auth_type", "username", "password", "api_key", "client_id", "client_secret"],
    defaultPort: "443",
    baseUrlPlaceholder: "https://api.your-tool.example.com",
    baseUrlHint: null,
  },
];

const SECUREWORKS_REGIONS = [
  { value: "US1", label: "US1 — api.ctpx.secureworks.com (default)",          url: "https://api.ctpx.secureworks.com" },
  { value: "US2", label: "US2 — api.delta.taegis.secureworks.com",            url: "https://api.delta.taegis.secureworks.com" },
  { value: "US3", label: "US3 — api.foxtrot.taegis.secureworks.com",          url: "https://api.foxtrot.taegis.secureworks.com" },
  { value: "EU1", label: "EU1 — api.echo.taegis.secureworks.com",             url: "https://api.echo.taegis.secureworks.com" },
  { value: "EU2", label: "EU2 — api.golf.taegis.secureworks.com",             url: "https://api.golf.taegis.secureworks.com" },
];

const GENERIC_AUTH_TYPES = [
  { value: "API_KEY_HEADER", label: "API Key Header" },
  { value: "BEARER_TOKEN",   label: "Bearer Token" },
  { value: "BASIC_AUTH",     label: "Basic Auth (username + password)" },
  { value: "OAUTH2_CLIENT_CREDENTIALS", label: "OAuth2 Client Credentials" },
  { value: "CUSTOM_HEADERS", label: "Custom Headers" },
  { value: "NO_AUTH",        label: "No Authentication" },
];

const SCHEDULE_OPTIONS = [
  { value: "15",   label: "Every 15 minutes" },
  { value: "30",   label: "Every 30 minutes" },
  { value: "60",   label: "Every hour (recommended)" },
  { value: "360",  label: "Every 6 hours" },
  { value: "720",  label: "Every 12 hours" },
  { value: "1440", label: "Every 24 hours" },
];

function generateApiKey() {
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  return Array.from({ length: 48 }, () => chars[Math.floor(Math.random() * chars.length)]).join("");
}

// ── Step progress bar ──────────────────────────────────────────────────────────

function StepBar({ current }) {
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 0, marginBottom: "2rem" }}>
      {STEPS.map((step, idx) => {
        const done    = step.id < current;
        const active  = step.id === current;
        return (
          <React.Fragment key={step.id}>
            <div style={{ display: "flex", flexDirection: "column", alignItems: "center", flex: 1 }}>
              <div style={{
                width: 28,
                height: 28,
                borderRadius: "50%",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                fontSize: ".8rem",
                fontWeight: 700,
                background: done ? "var(--accent)" : active ? "var(--accent)" : "var(--surface-2)",
                color: (done || active) ? "#fff" : "var(--text-3)",
                border: active ? "2px solid var(--accent)" : "2px solid transparent",
                boxShadow: active ? "0 0 0 3px var(--accent-10)" : "none",
                transition: "all .2s",
              }}>
                {done ? "✓" : step.id}
              </div>
              <span style={{
                fontSize: ".72rem",
                marginTop: 4,
                fontWeight: active ? 700 : 400,
                color: active ? "var(--accent)" : done ? "var(--text-2)" : "var(--text-3)",
                whiteSpace: "nowrap",
              }}>
                {step.label}
              </span>
            </div>
            {idx < STEPS.length - 1 && (
              <div style={{
                height: 2,
                flex: 2,
                background: done ? "var(--accent)" : "var(--border)",
                marginBottom: 20,
                transition: "background .2s",
              }} />
            )}
          </React.Fragment>
        );
      })}
    </div>
  );
}

// ── Radio card ─────────────────────────────────────────────────────────────────

function RadioCard({ value, selected, onSelect, label, desc }) {
  return (
    <button
      type="button"
      onClick={() => onSelect(value)}
      style={{
        display: "block",
        width: "100%",
        textAlign: "left",
        padding: "1rem 1.25rem",
        borderRadius: 8,
        border: `2px solid ${selected ? "var(--accent)" : "var(--border)"}`,
        background: selected ? "var(--accent-10)" : "var(--surface-2)",
        cursor: "pointer",
        marginBottom: ".75rem",
        transition: "border-color .15s, background .15s",
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: ".75rem" }}>
        <div style={{
          width: 16,
          height: 16,
          borderRadius: "50%",
          border: `2px solid ${selected ? "var(--accent)" : "var(--border-2)"}`,
          background: selected ? "var(--accent)" : "transparent",
          flexShrink: 0,
        }} />
        <div>
          <div style={{ fontWeight: 600, fontSize: ".9rem", color: "var(--text-1)" }}>{label}</div>
          {desc && <div style={{ fontSize: ".8rem", color: "var(--text-3)", marginTop: 2 }}>{desc}</div>}
        </div>
      </div>
    </button>
  );
}

// ── Connector card ─────────────────────────────────────────────────────────────

function ConnectorCard({ catalog, selected, onToggle }) {
  return (
    <button
      type="button"
      onClick={() => onToggle(catalog.type)}
      style={{
        display: "block",
        width: "100%",
        textAlign: "left",
        padding: "1rem 1.25rem",
        borderRadius: 8,
        border: `2px solid ${selected ? "var(--accent)" : "var(--border)"}`,
        background: selected ? "var(--accent-10)" : "var(--surface-2)",
        cursor: "pointer",
        marginBottom: ".75rem",
        transition: "border-color .15s, background .15s",
      }}
    >
      <div style={{ display: "flex", alignItems: "flex-start", gap: ".75rem" }}>
        <div style={{
          marginTop: 2,
          width: 16,
          height: 16,
          borderRadius: 4,
          border: `2px solid ${selected ? "var(--accent)" : "var(--border-2)"}`,
          background: selected ? "var(--accent)" : "transparent",
          flexShrink: 0,
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          color: "#fff",
          fontSize: ".65rem",
        }}>
          {selected ? "✓" : ""}
        </div>
        <div style={{ flex: 1 }}>
          <div style={{ display: "flex", alignItems: "center", gap: ".5rem" }}>
            <span style={{ fontWeight: 600, fontSize: ".9rem", color: "var(--text-1)" }}>{catalog.label}</span>
            <span style={{
              fontSize: ".68rem",
              padding: "1px 6px",
              borderRadius: 4,
              background: "var(--surface-3)",
              color: "var(--text-3)",
            }}>
              {catalog.category}
            </span>
          </div>
          <div style={{ fontSize: ".8rem", color: "var(--text-3)", marginTop: 2 }}>{catalog.desc}</div>
          <div style={{ fontSize: ".75rem", color: "var(--text-4)", marginTop: 4 }}>
            Auth: {catalog.authType}
          </div>
        </div>
      </div>
    </button>
  );
}

// ── Connector config form ──────────────────────────────────────────────────────

function ConnectorConfigForm({ catalog, config, onChange, index }) {
  const needs = catalog.fields;
  const isSecureworks = catalog.type === "secureworks_taegis";
  const isOpenvas     = catalog.type === "openvas_greenbone";
  const isGeneric     = catalog.type === "generic_rest_api";
  const genericAuth   = config.auth_type || "";
  const showBasic     = isGeneric && genericAuth === "BASIC_AUTH";
  const showApiKey    = isGeneric && ["API_KEY_HEADER", "BEARER_TOKEN"].includes(genericAuth);
  const showOauth     = isGeneric && genericAuth === "OAUTH2_CLIENT_CREDENTIALS";

  function field(key, label, type = "text", hint, placeholder = "") {
    return (
      <FormField key={key} label={label} hint={hint}>
        <FormInput
          value={config[key] || ""}
          onChange={(v) => onChange(index, key, v)}
          type={type}
          placeholder={placeholder}
        />
      </FormField>
    );
  }

  function handleRegionChange(region) {
    const entry = SECUREWORKS_REGIONS.find((r) => r.value === region);
    onChange(index, "region", region);
    if (entry) onChange(index, "base_url", entry.url);
  }

  return (
    <div style={{ paddingTop: ".5rem" }}>

      {/* ── Secureworks: region picker sets base_url automatically ── */}
      {isSecureworks && (
        <>
          <FormField
            label="Region"
            hint="Select your Taegis tenant region. The API endpoint is set automatically."
          >
            <FormSelect
              value={config.region || "US1"}
              onChange={handleRegionChange}
              options={SECUREWORKS_REGIONS.map((r) => ({ value: r.value, label: r.label }))}
            />
          </FormField>
          <FormField
            label="API Endpoint"
            hint="Auto-filled from region. Override only if using a custom proxy."
          >
            <FormInput
              value={config.base_url || SECUREWORKS_REGIONS[0].url}
              onChange={(v) => onChange(index, "base_url", v)}
              placeholder={SECUREWORKS_REGIONS[0].url}
            />
          </FormField>
          {field("client_id",     "OAuth2 Client ID",     "text",     "Found in the Taegis portal under API Credentials.")}
          {field("client_secret", "OAuth2 Client Secret", "password", "Found in the Taegis portal under API Credentials.")}
        </>
      )}

      {/* ── OpenVAS: separate Host + Port fields, GMP protocol ── */}
      {isOpenvas && (
        <>
          <div style={{ padding: ".5rem .75rem", marginBottom: ".75rem", borderRadius: 6, background: "var(--surface-3)", fontSize: ".82rem", color: "var(--text-3)", borderLeft: "3px solid var(--accent)" }}>
            Connects via <strong>Greenbone Management Protocol (GMP) over TLS</strong> — not HTTP/HTTPS.
            Default port is 9392 for Greenbone Community Edition / Greenbone Enterprise.
          </div>
          <FormField label="Host" hint="Hostname or IP address of the OpenVAS / Greenbone scanner.">
            <FormInput
              value={config.openvas_host || ""}
              onChange={(v) => onChange(index, "openvas_host", v)}
              placeholder="192.168.1.10 or openvas.internal"
            />
          </FormField>
          <FormField label="Port" hint="GMP port — default 9392 (Greenbone) or 9390 (older OpenVAS).">
            <FormInput
              type="number"
              value={config.openvas_port !== undefined ? String(config.openvas_port) : "9392"}
              onChange={(v) => onChange(index, "openvas_port", v)}
              placeholder="9392"
            />
          </FormField>
          {field("username", "Username", "text",     "Greenbone / OpenVAS admin username.")}
          {field("password", "Password", "password", "Greenbone / OpenVAS admin password.")}
        </>
      )}

      {/* ── All other connectors ── */}
      {!isSecureworks && !isOpenvas && needs.includes("base_url") && (
        <FormField label="Base URL" hint={catalog.baseUrlHint || undefined}>
          <FormInput
            value={config.base_url || ""}
            onChange={(v) => onChange(index, "base_url", v)}
            placeholder={catalog.baseUrlPlaceholder || "https://your-tool.example.com"}
          />
        </FormField>
      )}

      {!isSecureworks && !isOpenvas && needs.includes("auth_type") && (
        <FormField label="Authentication Type">
          <FormSelect
            value={config.auth_type || ""}
            onChange={(v) => onChange(index, "auth_type", v)}
            options={GENERIC_AUTH_TYPES}
            placeholder="Select auth type…"
          />
        </FormField>
      )}

      {!isSecureworks && !isOpenvas && needs.includes("username") && (!isGeneric || showBasic) &&
        field("username", "Username")}
      {!isSecureworks && !isOpenvas && needs.includes("password") && (!isGeneric || showBasic) &&
        field("password", "Password", "password")}

      {!isSecureworks && needs.includes("api_key") && (!isGeneric || showApiKey) &&
        field("api_key",
          isGeneric && genericAuth === "BEARER_TOKEN" ? "Bearer Token" : "API Key",
          "password",
          catalog.type === "fortinet_fortigate"
            ? "REST API token generated in System > Admin > REST API Admin on FortiGate."
            : undefined
        )}

      {!isSecureworks && needs.includes("client_id") && (!isGeneric || showOauth) &&
        field("client_id", "OAuth2 Client ID")}
      {!isSecureworks && needs.includes("client_secret") && (!isGeneric || showOauth) &&
        field("client_secret", "OAuth2 Client Secret", "password")}

      <FormField label="Sync Schedule">
        <FormSelect
          value={String(config.schedule_interval_minutes || "60")}
          onChange={(v) => onChange(index, "schedule_interval_minutes", parseInt(v, 10))}
          options={SCHEDULE_OPTIONS}
        />
      </FormField>
    </div>
  );
}

// ── Test result display ─────────────────────────────────────────────────────────

function TestResult({ name, result }) {
  if (!result) return null;
  const ok = result.status === "ok";
  return (
    <div style={{
      padding: ".75rem 1rem",
      borderRadius: 6,
      border: `1px solid ${ok ? "var(--success-border, #1a7f37)" : "var(--danger-border, #cf222e)"}`,
      background: ok ? "var(--success-bg, rgba(26,127,55,.08))" : "var(--danger-bg, rgba(207,34,46,.08))",
      marginBottom: ".5rem",
    }}>
      <div style={{ display: "flex", alignItems: "center", gap: ".5rem" }}>
        <span style={{ fontSize: "1.1rem" }}>{ok ? "✓" : "✗"}</span>
        <strong style={{ fontSize: ".87rem" }}>{name}</strong>
        <StatusPill tone={ok ? "success" : "danger"}>{ok ? "Connected" : "Failed"}</StatusPill>
      </div>
      {result.message && (
        <div style={{ fontSize: ".8rem", color: "var(--text-3)", marginTop: 4 }}>{result.message}</div>
      )}
    </div>
  );
}

// ── Main wizard ────────────────────────────────────────────────────────────────

export default function ClientCreatePage() {
  const navigate = useNavigate();

  // Step state
  const [step, setStep] = useState(1);

  // Step 1 — Basic info
  const [name, setName]           = useState("");
  const [description, setDesc]    = useState("");
  const [apiKey, setApiKey]       = useState("");

  // Step 2 — Access method
  const [accessMethod, setAccessMethod] = useState("public_api");

  // Step 3 — Infrastructure type
  const [infraType, setInfraType] = useState("cloud");

  // Step 4 — Connector selection
  const [selectedConnectors, setSelectedConnectors] = useState([]);

  // Step 5 — Connector configs (one per selected connector)
  const [connectorConfigs, setConnectorConfigs] = useState({});

  // Test + Save state
  const [saving, setSaving]       = useState(false);
  const [testing, setTesting]     = useState(false);
  const [error, setError]         = useState("");
  const [fieldErrors, setFieldErrors] = useState({});
  const [testResults, setTestResults] = useState({});
  const [savedClient, setSavedClient] = useState(null);

  // ── Helpers ──────────────────────────────────────────────────────────────────

  function toggleConnector(type) {
    setSelectedConnectors((prev) =>
      prev.includes(type) ? prev.filter((t) => t !== type) : [...prev, type]
    );
  }

  function updateConnectorConfig(index, key, value) {
    const type = selectedConnectors[index];
    setConnectorConfigs((prev) => ({
      ...prev,
      [type]: { ...(prev[type] || {}), [key]: value },
    }));
  }

  function getConfig(type) {
    return connectorConfigs[type] || {};
  }

  function connectorName(type) {
    const catalog = CONNECTOR_CATALOG.find((c) => c.type === type);
    return getConfig(type).name || catalog?.label || type;
  }

  // ── Validation ───────────────────────────────────────────────────────────────

  function validateStep() {
    const errs = {};
    if (step === 1) {
      if (!name.trim())   errs.name   = "Client name is required.";
      if (!apiKey.trim()) errs.apiKey = "API key is required.";
    }
    if (step === 4 && selectedConnectors.length === 0) {
      errs.connectors = "Select at least one connector, or skip to create the client without connectors.";
    }
    if (step === 5) {
      selectedConnectors.forEach((type, i) => {
        const cfg = getConfig(type);
        if (type === "openvas_greenbone") {
          if (!cfg.openvas_host?.trim()) errs[`connector_${i}_openvas_host`] = "Host is required.";
          if (!cfg.username)             errs[`connector_${i}_username`]     = "Username is required.";
          if (!cfg.password)             errs[`connector_${i}_password`]     = "Password is required.";
        } else if (type === "secureworks_taegis") {
          if (!cfg.client_id)     errs[`connector_${i}_client_id`]     = "Client ID is required.";
          if (!cfg.client_secret) errs[`connector_${i}_client_secret`] = "Client secret is required.";
        } else if (type === "fortinet_fortigate") {
          if (!cfg.base_url) errs[`connector_${i}_base_url`] = "Base URL is required.";
          if (!cfg.api_key)  errs[`connector_${i}_api_key`]  = "API key is required.";
        } else {
          if (!cfg.base_url) errs[`connector_${i}_base_url`] = "Base URL is required.";
          const catalog = CONNECTOR_CATALOG.find((c) => c.type === type);
          if (catalog?.fields.includes("username") && type !== "generic_rest_api" && !cfg.username)
            errs[`connector_${i}_username`] = "Username is required.";
          if (catalog?.fields.includes("password") && type !== "generic_rest_api" && !cfg.password)
            errs[`connector_${i}_password`] = "Password is required.";
        }
      });
    }
    setFieldErrors(errs);
    return Object.keys(errs).length === 0;
  }

  function buildConnectorPayload(type, idx) {
    const cfg     = getConfig(type);
    const catalog = CONNECTOR_CATALOG.find((c) => c.type === type);

    let base_url = cfg.base_url || "";

    // OpenVAS: combine separate host + port fields into "host:port"
    if (type === "openvas_greenbone") {
      const host = (cfg.openvas_host || "").trim();
      const port = (cfg.openvas_port !== undefined && String(cfg.openvas_port).trim())
        ? String(cfg.openvas_port).trim()
        : "9392";
      base_url = host ? `${host}:${port}` : "";
    }

    // Secureworks: derive base_url from selected region if not manually overridden
    if (type === "secureworks_taegis" && !base_url) {
      const region = cfg.region || "US1";
      const entry  = SECUREWORKS_REGIONS.find((r) => r.value === region);
      base_url = entry ? entry.url : SECUREWORKS_REGIONS[0].url;
    }

    return {
      connector_type:            type,
      name:                      cfg.name || catalog.label,
      base_url:                  base_url,
      username:                  cfg.username || undefined,
      password:                  cfg.password || undefined,
      api_key:                   cfg.api_key  || undefined,
      client_id:                 cfg.client_id     || undefined,
      client_secret:             cfg.client_secret || undefined,
      auth_type:                 cfg.auth_type     || undefined,
      schedule_interval_minutes: cfg.schedule_interval_minutes || 60,
    };
  }

  // ── Navigation ───────────────────────────────────────────────────────────────

  function goNext() {
    if (!validateStep()) return;
    if (step === 4 && selectedConnectors.length === 0) {
      // Allow skipping connectors — go directly to review
      setStep(5);
      return;
    }
    setStep((s) => Math.min(s + 1, STEPS.length));
  }

  function goBack() {
    setError("");
    setStep((s) => Math.max(s - 1, 1));
  }

  // ── Test connections ──────────────────────────────────────────────────────────

  async function handleTestConnections() {
    if (!savedClient) {
      // Need to save first before testing
      const ok = await handleSave(true);
      if (!ok) return;
    }
    if (!savedClient) return;

    setTesting(true);
    const results = {};
    for (const connId of (savedClient.connector_ids || [])) {
      const label = selectedConnectors[savedClient.connector_ids.indexOf(connId)]
        ? CONNECTOR_CATALOG.find((c) => c.type === selectedConnectors[savedClient.connector_ids.indexOf(connId)])?.label
        : connId;
      try {
        const r = await connectorsApi.test(connId);
        results[connId] = { status: r.data.status || "ok", message: r.data.message };
      } catch (e) {
        results[connId] = {
          status: "error",
          message: e.response?.data?.detail || "Connection test failed.",
        };
      }
    }
    setTestResults(results);
    setTesting(false);
  }

  // ── Save / onboard ────────────────────────────────────────────────────────────

  async function handleSave(quiet = false) {
    if (!validateStep()) return false;

    setSaving(true);
    setError("");

    const payload = {
      name:                name.trim(),
      description:         description.trim() || undefined,
      api_key:             apiKey.trim(),
      access_method:       accessMethod,
      infrastructure_type: infraType,
      connectors:          selectedConnectors.map((type, i) => buildConnectorPayload(type, i)),
    };

    try {
      const r = await clients.onboard(payload);
      setSavedClient(r.data);
      if (!quiet) {
        navigate(`/admin/clients/${r.data.client.id}`, { replace: true });
      }
      return true;
    } catch (err) {
      const detail = err.response?.data?.detail;
      if (typeof detail === "string") {
        setError(detail);
      } else if (Array.isArray(detail)) {
        const errs = {};
        detail.forEach((d) => {
          const field = d.loc?.[d.loc.length - 1];
          if (field) errs[field] = d.msg;
        });
        setFieldErrors(errs);
      } else {
        setError("Failed to create client. Please check your inputs and try again.");
      }
      return false;
    } finally {
      setSaving(false);
    }
  }

  async function handleFinalSave() {
    if (savedClient) {
      // Already saved during test — navigate to the client
      navigate(`/admin/clients/${savedClient.client.id}`, { replace: true });
      return;
    }
    await handleSave(false);
  }

  // ── Render helpers ────────────────────────────────────────────────────────────

  function navButtons(opts = {}) {
    const { hideNext, nextLabel, onNext } = opts;
    return (
      <div style={{ display: "flex", gap: ".75rem", marginTop: "1.5rem", alignItems: "center" }}>
        {step > 1 && (
          <button className="portal-button portal-button--secondary" type="button" onClick={goBack}>
            ← Back
          </button>
        )}
        {!hideNext && (
          <button
            className="portal-button portal-button--primary"
            type="button"
            onClick={onNext || goNext}
            disabled={saving}
          >
            {nextLabel || "Continue →"}
          </button>
        )}
        <button
          className="portal-button portal-button--secondary"
          type="button"
          onClick={() => navigate("/admin/clients")}
        >
          Cancel
        </button>
      </div>
    );
  }

  // ── Step renderers ────────────────────────────────────────────────────────────

  function renderStep1() {
    return (
      <Panel title="1 — Client Information">
        <FormField label="Client name" required error={fieldErrors.name}>
          <FormInput value={name} onChange={setName} placeholder="e.g. Acme Corp" />
        </FormField>

        <FormField
          label="Description"
          hint="Optional — brief notes about this client (sector, size, scope)."
        >
          <FormTextarea
            value={description}
            onChange={setDesc}
            placeholder="e.g. Mid-market financial client, EMEA region"
            rows={3}
          />
        </FormField>

        <FormField
          label="Client portal API key"
          required
          hint="Stored in Vault — never returned in API responses. Used for client portal authentication."
          error={fieldErrors.apiKey}
        >
          <div style={{ display: "flex", gap: ".5rem" }}>
            <div style={{ flex: 1 }}>
              <FormInput
                value={apiKey}
                onChange={setApiKey}
                placeholder="Paste or generate a strong random key"
                type="password"
              />
            </div>
            <button
              className="portal-button portal-button--secondary"
              type="button"
              onClick={() => setApiKey(generateApiKey())}
            >
              Generate
            </button>
          </div>
        </FormField>

        {navButtons()}
      </Panel>
    );
  }

  function renderStep2() {
    return (
      <Panel title="2 — Access Method">
        <p style={{ fontSize: ".87rem", color: "var(--text-3)", marginBottom: "1.25rem" }}>
          Choose how HUNTER will reach this client's security tools.
        </p>
        {ACCESS_METHODS.map((m) => (
          <RadioCard
            key={m.value}
            value={m.value}
            selected={accessMethod === m.value}
            onSelect={setAccessMethod}
            label={m.label}
            desc={m.desc}
          />
        ))}
        {accessMethod === "wireguard" && (
          <div style={{
            padding: ".875rem 1rem",
            borderRadius: 6,
            background: "var(--info-bg, rgba(47,125,246,.08))",
            border: "1px solid var(--info-border, rgba(47,125,246,.25))",
            fontSize: ".83rem",
            color: "var(--text-2)",
            marginTop: ".5rem",
          }}>
            <strong>WireGuard VPN</strong> — After the client is saved, go to the client detail page
            to provision the WireGuard peer and download the configuration file. All on-premise
            connector calls will automatically route through the tunnel.
          </div>
        )}
        {navButtons()}
      </Panel>
    );
  }

  function renderStep3() {
    return (
      <Panel title="3 — Infrastructure Type">
        <p style={{ fontSize: ".87rem", color: "var(--text-3)", marginBottom: "1.25rem" }}>
          Describe where this client's security tools are hosted.
        </p>
        {INFRASTRUCTURE_TYPES.map((t) => (
          <RadioCard
            key={t.value}
            value={t.value}
            selected={infraType === t.value}
            onSelect={setInfraType}
            label={t.label}
            desc={t.desc}
          />
        ))}
        {infraType === "on_premise" && accessMethod === "public_api" && (
          <div style={{
            padding: ".875rem 1rem",
            borderRadius: 6,
            background: "var(--warning-bg, rgba(221,139,18,.08))",
            border: "1px solid var(--warning-border, rgba(221,139,18,.3))",
            fontSize: ".83rem",
            color: "var(--text-2)",
            marginTop: ".5rem",
          }}>
            <strong>Tip:</strong> On-premise infrastructure typically requires WireGuard VPN to
            reach private connector APIs. Consider switching the access method to{" "}
            <strong>WireGuard VPN</strong> in the previous step.
          </div>
        )}
        {navButtons()}
      </Panel>
    );
  }

  function renderStep4() {
    return (
      <Panel title="4 — Select Connectors">
        <p style={{ fontSize: ".87rem", color: "var(--text-3)", marginBottom: "1.25rem" }}>
          Choose one or more security tools to connect. You can add more connectors later
          from the client's environment page.
        </p>
        {fieldErrors.connectors && (
          <div className="form-error" style={{ marginBottom: ".75rem" }}>{fieldErrors.connectors}</div>
        )}
        {CONNECTOR_CATALOG.map((cat) => (
          <ConnectorCard
            key={cat.type}
            catalog={cat}
            selected={selectedConnectors.includes(cat.type)}
            onToggle={toggleConnector}
          />
        ))}
        <div style={{ display: "flex", gap: ".75rem", marginTop: "1.5rem", alignItems: "center" }}>
          {step > 1 && (
            <button className="portal-button portal-button--secondary" type="button" onClick={goBack}>
              ← Back
            </button>
          )}
          {selectedConnectors.length > 0 ? (
            <button className="portal-button portal-button--primary" type="button" onClick={goNext}>
              Configure {selectedConnectors.length} connector{selectedConnectors.length !== 1 ? "s" : ""} →
            </button>
          ) : (
            <button
              className="portal-button portal-button--primary"
              type="button"
              onClick={() => { setFieldErrors({}); setStep(5); }}
            >
              Skip connectors — save client only →
            </button>
          )}
          <button
            className="portal-button portal-button--secondary"
            type="button"
            onClick={() => navigate("/admin/clients")}
          >
            Cancel
          </button>
        </div>
      </Panel>
    );
  }

  function renderStep5() {
    return (
      <>
        {selectedConnectors.length > 0 && (
          <Panel title="5 — Configure Connectors">
            <p style={{ fontSize: ".87rem", color: "var(--text-3)", marginBottom: "1.25rem" }}>
              Fill in the connection details for each selected connector. Credentials are stored
              in Vault and never exposed in the UI after saving.
            </p>
            {selectedConnectors.map((type, idx) => {
              const catalog = CONNECTOR_CATALOG.find((c) => c.type === type);
              return (
                <div key={type} style={{
                  border: "1px solid var(--border)",
                  borderRadius: 8,
                  marginBottom: "1.25rem",
                  overflow: "hidden",
                }}>
                  <div style={{
                    padding: ".75rem 1.125rem",
                    background: "var(--surface-2)",
                    borderBottom: "1px solid var(--border)",
                    display: "flex",
                    alignItems: "center",
                    gap: ".75rem",
                  }}>
                    <strong style={{ fontSize: ".9rem" }}>{catalog.label}</strong>
                    <span style={{
                      fontSize: ".7rem",
                      padding: "2px 7px",
                      borderRadius: 4,
                      background: "var(--surface-3)",
                      color: "var(--text-3)",
                    }}>
                      {catalog.category}
                    </span>
                    <span style={{ marginLeft: "auto", fontSize: ".75rem", color: "var(--text-3)" }}>
                      Auth: {catalog.authType}
                    </span>
                  </div>
                  <div style={{ padding: "1rem 1.125rem" }}>
                    <FormField label="Connector display name">
                      <FormInput
                        value={getConfig(type).name || ""}
                        onChange={(v) => updateConnectorConfig(idx, "name", v)}
                        placeholder={catalog.label}
                      />
                    </FormField>
                    <ConnectorConfigForm
                      catalog={catalog}
                      config={getConfig(type)}
                      onChange={updateConnectorConfig}
                      index={idx}
                    />
                    {Object.keys(fieldErrors)
                      .filter((k) => k.startsWith(`connector_${idx}_`))
                      .map((k) => (
                        <div key={k} className="form-error">{fieldErrors[k]}</div>
                      ))}
                  </div>
                </div>
              );
            })}
          </Panel>
        )}

        <Panel title={selectedConnectors.length > 0 ? "Review & Save" : "5 — Review & Save"}>
          <div style={{ fontSize: ".87rem", color: "var(--text-2)", marginBottom: "1.25rem" }}>
            <div style={{ marginBottom: ".5rem" }}>
              <strong>Client:</strong> {name}
              {description && <span style={{ color: "var(--text-3)" }}> — {description}</span>}
            </div>
            <div style={{ marginBottom: ".5rem" }}>
              <strong>Access method:</strong>{" "}
              {ACCESS_METHODS.find((m) => m.value === accessMethod)?.label}
            </div>
            <div style={{ marginBottom: ".5rem" }}>
              <strong>Infrastructure:</strong>{" "}
              {INFRASTRUCTURE_TYPES.find((t) => t.value === infraType)?.label}
            </div>
            <div>
              <strong>Connectors:</strong>{" "}
              {selectedConnectors.length === 0
                ? "None (can be added later)"
                : selectedConnectors
                    .map((t) => getConfig(t).name || CONNECTOR_CATALOG.find((c) => c.type === t)?.label)
                    .join(", ")}
            </div>
          </div>

          {error && (
            <div className="login-error" style={{ marginBottom: "1rem" }}>{error}</div>
          )}

          {/* Test results */}
          {Object.keys(testResults).length > 0 && (
            <div style={{ marginBottom: "1rem" }}>
              <div style={{ fontWeight: 600, fontSize: ".85rem", marginBottom: ".5rem" }}>
                Connection Test Results
              </div>
              {(savedClient?.connector_ids || []).map((connId, i) => {
                const type = selectedConnectors[i];
                const label = getConfig(type)?.name || CONNECTOR_CATALOG.find((c) => c.type === type)?.label || connId;
                return <TestResult key={connId} name={label} result={testResults[connId]} />;
              })}
            </div>
          )}

          <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", alignItems: "center" }}>
            <button className="portal-button portal-button--secondary" type="button" onClick={goBack}>
              ← Back
            </button>

            {selectedConnectors.length > 0 && (
              <button
                className="portal-button portal-button--secondary"
                type="button"
                onClick={handleTestConnections}
                disabled={testing || saving}
              >
                {testing ? "Testing…" : savedClient ? "Re-test Connections" : "Test Connections"}
              </button>
            )}

            <button
              className="portal-button portal-button--primary"
              type="button"
              onClick={handleFinalSave}
              disabled={saving || testing}
            >
              {saving ? "Saving…" : savedClient ? "Go to Client →" : "Save Client"}
            </button>

            <button
              className="portal-button portal-button--secondary"
              type="button"
              onClick={() => navigate("/admin/clients")}
            >
              Cancel
            </button>
          </div>
        </Panel>
      </>
    );
  }

  // ── Main render ───────────────────────────────────────────────────────────────

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Clients"
          title="Add Client"
          subtitle="Register a new client tenant and configure their security tool connectors."
          actions={
            <button
              className="portal-button portal-button--secondary"
              onClick={() => navigate("/admin/clients")}
            >
              Cancel
            </button>
          }
        />

        <div style={{ maxWidth: 720 }}>
          <StepBar current={step} />

          {step === 1 && renderStep1()}
          {step === 2 && renderStep2()}
          {step === 3 && renderStep3()}
          {step === 4 && renderStep4()}
          {step === 5 && renderStep5()}
        </div>
      </div>
    </AdminLayout>
  );
}
