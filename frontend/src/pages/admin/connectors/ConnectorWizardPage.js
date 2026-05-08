import React, { useEffect, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  EmptyState, FormField, FormInput, FormSelect, LoadingState,
  Panel, PortalPageHeader, useToast,
} from "../../../components/PortalShell";
import SecretInput from "../../../components/connectors/SecretInput";
import ConnectorTypeBadge from "../../../components/connectors/ConnectorTypeBadge";
import {
  AUTH_TYPES, CONNECTION_MODE_OPTS, DATA_TYPE_OPTS,
  defaultConnectionMode, isPushConnector,
} from "../../../utils/connectorUtils";
import { connectors } from "../../../services/connectorsApi";
import { environments } from "../../../services/environmentsApi";

const AUTH_TYPE_OPTS  = Object.entries(AUTH_TYPES).map(([value, label]) => ({ value, label }));
const METHOD_OPTS     = ["GET", "POST", "PUT"].map((v) => ({ value: v, label: v }));

// ── Step indicator ────────────────────────────────────────────────────────────

function StepIndicator({ steps, current }) {
  return (
    <div style={{ display: "flex", gap: ".3rem", flexWrap: "wrap", marginBottom: "1.5rem" }}>
      {steps.map((label, i) => (
        <span
          key={i}
          style={{
            padding: ".3rem .8rem",
            borderRadius: "2rem",
            fontSize: ".82rem",
            fontWeight: i === current ? 700 : 400,
            background: i < current ? "var(--success, #22c55e)" : i === current ? "var(--teal, #0d9488)" : "var(--surface-2, #1e293b)",
            color: i <= current ? "#fff" : "var(--text-2, #94a3b8)",
          }}
        >
          {i < current ? `✓ ${label}` : `${i + 1}. ${label}`}
        </span>
      ))}
    </div>
  );
}

// Steps per connector type
function pullSteps() { return ["Template", "Basics", "Auth", "Endpoints", "Mappings", "Review"]; }
function pushSteps() { return ["Template", "Basics", "Ingest info", "Review"]; }

// ── Step 0: Template picker ───────────────────────────────────────────────────

function TemplateStep({ templates, selected, onSelect }) {
  const [filter, setFilter] = useState("");

  const filtered = templates.filter((t) => {
    const q = filter.toLowerCase();
    return !q || t.name.toLowerCase().includes(q) || (t.category || "").toLowerCase().includes(q);
  });

  const byCategory = filtered.reduce((acc, t) => {
    const cat = t.category || "Other";
    if (!acc[cat]) acc[cat] = [];
    acc[cat].push(t);
    return acc;
  }, {});

  return (
    <Panel title="Choose a connector template">
      <div style={{ marginBottom: "1rem" }}>
        <input
          className="form-input"
          placeholder="Filter templates…"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
      </div>

      {Object.entries(byCategory).map(([cat, list]) => (
        <div key={cat} style={{ marginBottom: "1.25rem" }}>
          <div style={{ fontSize: ".78rem", fontWeight: 700, letterSpacing: ".06em", color: "var(--text-2)", marginBottom: ".5rem", textTransform: "uppercase" }}>
            {cat}
          </div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: ".5rem" }}>
            {list.map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => onSelect(t)}
                style={{
                  display: "flex",
                  flexDirection: "column",
                  alignItems: "flex-start",
                  gap: ".3rem",
                  padding: ".65rem 1rem",
                  border: selected?.id === t.id ? "2px solid var(--teal, #0d9488)" : "1px solid var(--border, #334155)",
                  borderRadius: ".5rem",
                  background: selected?.id === t.id ? "rgba(13,148,136,.1)" : "var(--surface-1, #0f172a)",
                  cursor: "pointer",
                  textAlign: "left",
                  minWidth: 140,
                }}
              >
                <span style={{ fontWeight: 600, fontSize: ".9rem" }}>{t.name}</span>
                <ConnectorTypeBadge template={t} />
              </button>
            ))}
          </div>
        </div>
      ))}

      {filtered.length === 0 && (
        <EmptyState label="No templates found." detail="Try a different search term." />
      )}
    </Panel>
  );
}

// ── Step 1: Basics ────────────────────────────────────────────────────────────

function BasicsStep({ data, onChange, isPush }) {
  return (
    <Panel title="Basic configuration">
      <FormField label="Connector name" required>
        <FormInput
          value={data.name}
          onChange={(v) => onChange({ name: v })}
          placeholder="e.g. Prod SecureWorks Taegis"
        />
      </FormField>
      {!isPush && (
        <>
          <FormField label="Base URL" required hint="Root URL of the API — no trailing slash">
            <FormInput
              value={data.base_url}
              onChange={(v) => onChange({ base_url: v })}
              placeholder="https://api.example.com"
            />
          </FormField>
          <FormField label="Connection mode">
            <FormSelect
              value={data.connection_mode}
              onChange={(v) => onChange({ connection_mode: v })}
              options={CONNECTION_MODE_OPTS}
            />
          </FormField>
        </>
      )}
      {isPush && (
        <FormField label="Description">
          <FormInput
            value={data.description || ""}
            onChange={(v) => onChange({ description: v })}
            placeholder="Optional description"
          />
        </FormField>
      )}
    </Panel>
  );
}

// ── Step 2 (pull): Auth ───────────────────────────────────────────────────────

function AuthStep({ data, onChange }) {
  const { auth_type, headerName, username, tokenUrl, oauthClientId,
          apiKey, bearerToken, password, clientSecret } = data;
  const set = (patch) => onChange(patch);

  return (
    <Panel title="Authentication">
      <FormField label="Auth type" required>
        <FormSelect value={auth_type} onChange={(v) => set({ auth_type: v })} options={AUTH_TYPE_OPTS} />
      </FormField>

      {auth_type === "API_KEY_HEADER" && (
        <>
          <FormField label="Header name" hint="e.g. X-API-Key">
            <FormInput value={headerName || ""} onChange={(v) => set({ headerName: v })} placeholder="X-API-Key" />
          </FormField>
          <FormField label="API key" required>
            <SecretInput value={apiKey || ""} onChange={(v) => set({ apiKey: v })} placeholder="Enter API key" isSaved={false} />
          </FormField>
        </>
      )}

      {auth_type === "BEARER_TOKEN" && (
        <FormField label="Bearer token" required>
          <SecretInput value={bearerToken || ""} onChange={(v) => set({ bearerToken: v })} placeholder="Enter bearer token" isSaved={false} />
        </FormField>
      )}

      {auth_type === "BASIC_AUTH" && (
        <>
          <FormField label="Username" required>
            <FormInput value={username || ""} onChange={(v) => set({ username: v })} placeholder="username" />
          </FormField>
          <FormField label="Password" required>
            <SecretInput value={password || ""} onChange={(v) => set({ password: v })} placeholder="Enter password" isSaved={false} />
          </FormField>
        </>
      )}

      {auth_type === "OAUTH2_CLIENT_CREDENTIALS" && (
        <>
          <FormField label="Token URL" required>
            <FormInput value={tokenUrl || ""} onChange={(v) => set({ tokenUrl: v })} placeholder="https://auth.example.com/oauth/token" />
          </FormField>
          <FormField label="Client ID" required>
            <FormInput value={oauthClientId || ""} onChange={(v) => set({ oauthClientId: v })} placeholder="client-id" />
          </FormField>
          <FormField label="Client secret" required>
            <SecretInput value={clientSecret || ""} onChange={(v) => set({ clientSecret: v })} placeholder="Enter client secret" isSaved={false} />
          </FormField>
        </>
      )}

      {auth_type === "NO_AUTH" && (
        <div style={{ color: "var(--text-2)", fontSize: ".9rem", padding: ".5rem 0" }}>
          No authentication required for this connector.
        </div>
      )}
    </Panel>
  );
}

// ── Step 3 (pull): Endpoints ──────────────────────────────────────────────────

function EndpointsStep({ endpoints, onChange }) {
  function add() {
    onChange([...endpoints, { data_type: "alerts", method: "GET", path: "", schedule_interval: 60, enabled: true }]);
  }
  function update(i, patch) {
    onChange(endpoints.map((ep, idx) => idx === i ? { ...ep, ...patch } : ep));
  }
  function remove(i) {
    onChange(endpoints.filter((_, idx) => idx !== i));
  }

  return (
    <Panel
      title="Endpoints"
      actions={
        <button className="portal-button portal-button--secondary portal-button--sm" type="button" onClick={add}>
          + Add endpoint
        </button>
      }
    >
      {endpoints.length === 0 && (
        <EmptyState label="No endpoints yet." detail="Add at least one endpoint to collect data." />
      )}
      {endpoints.map((ep, i) => (
        <div
          key={i}
          style={{ border: "1px solid var(--border)", borderRadius: ".5rem", padding: "1rem", marginBottom: ".75rem" }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: ".75rem" }}>
            <span style={{ fontWeight: 600, fontSize: ".9rem" }}>Endpoint {i + 1}</span>
            <button
              type="button"
              className="portal-button portal-button--secondary portal-button--sm"
              onClick={() => remove(i)}
            >
              Remove
            </button>
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: ".75rem" }}>
            <FormField label="Data type">
              <FormSelect value={ep.data_type} onChange={(v) => update(i, { data_type: v })} options={DATA_TYPE_OPTS} />
            </FormField>
            <FormField label="Method">
              <FormSelect value={ep.method} onChange={(v) => update(i, { method: v })} options={METHOD_OPTS} />
            </FormField>
          </div>
          <FormField label="Path" hint="Relative to base URL, e.g. /api/v1/alerts">
            <FormInput value={ep.path} onChange={(v) => update(i, { path: v })} placeholder="/api/v1/data" />
          </FormField>
          <FormField label="Schedule interval (minutes)">
            <FormInput
              type="number"
              value={String(ep.schedule_interval || 60)}
              onChange={(v) => update(i, { schedule_interval: parseInt(v, 10) || 60 })}
              placeholder="60"
            />
          </FormField>
        </div>
      ))}
    </Panel>
  );
}

// ── Step 4 (pull): Mappings ───────────────────────────────────────────────────

function MappingsStep({ mappings, onChange }) {
  function add() {
    onChange([...mappings, { source_field: "", target_field: "", required: false }]);
  }
  function update(i, patch) {
    onChange(mappings.map((m, idx) => idx === i ? { ...m, ...patch } : m));
  }
  function remove(i) {
    onChange(mappings.filter((_, idx) => idx !== i));
  }

  return (
    <Panel
      title="Field mappings"
      subtitle="Optional — map source fields to normalized fields. Leave empty to use defaults."
      actions={
        <button className="portal-button portal-button--secondary portal-button--sm" type="button" onClick={add}>
          + Add mapping
        </button>
      }
    >
      {mappings.length === 0 && (
        <div style={{ color: "var(--text-2)", fontSize: ".9rem", padding: ".5rem 0" }}>
          No mappings — defaults will be applied automatically.
        </div>
      )}
      {mappings.map((m, i) => (
        <div
          key={i}
          style={{ display: "grid", gridTemplateColumns: "1fr 1fr auto", gap: ".5rem", alignItems: "end", marginBottom: ".5rem" }}
        >
          <FormField label={i === 0 ? "Source field" : ""}>
            <FormInput value={m.source_field} onChange={(v) => update(i, { source_field: v })} placeholder="event.id" />
          </FormField>
          <FormField label={i === 0 ? "Target field" : ""}>
            <FormInput value={m.target_field} onChange={(v) => update(i, { target_field: v })} placeholder="id" />
          </FormField>
          <button
            type="button"
            className="portal-button portal-button--secondary portal-button--sm"
            onClick={() => remove(i)}
          >
            ✕
          </button>
        </div>
      ))}
    </Panel>
  );
}

// ── Step 2 (push): Ingest info ────────────────────────────────────────────────

function IngestInfoStep({ template }) {
  return (
    <Panel title="Ingestion instructions">
      <div style={{ background: "var(--surface-2)", borderRadius: ".5rem", padding: "1rem", marginBottom: "1rem" }}>
        <p style={{ margin: 0, lineHeight: 1.6 }}>
          <strong>{template?.name}</strong> is a push-based connector. After creating, configure your
          source system to push data to HUNTER using the endpoint shown on the connector detail page.
        </p>
      </div>
      <div style={{ color: "var(--text-2)", fontSize: ".9rem", lineHeight: 1.75 }}>
        {template?.category === "Syslog" && (
          <p style={{ margin: "0 0 .75rem" }}>
            <strong>Syslog:</strong> configure your syslog sender to forward to the HUNTER syslog listener address
            on UDP/TCP 514. The listener address is shown on the connector detail page after creation.
          </p>
        )}
        {template?.category === "Webhook" && (
          <p style={{ margin: "0 0 .75rem" }}>
            <strong>Webhook:</strong> after creation, copy the webhook URL and signing secret from the connector
            detail page and configure them in your source system.
          </p>
        )}
        {template?.category === "File Upload" && (
          <p style={{ margin: "0 0 .75rem" }}>
            <strong>File upload:</strong> use the upload endpoint from the connector detail page to POST
            JSON or CSV payloads via API or the admin UI.
          </p>
        )}
        <p style={{ margin: 0 }}>
          No authentication is needed for push connectors. HUNTER validates inbound data using a
          per-connector token that is shown on the detail page.
        </p>
      </div>
    </Panel>
  );
}

// ── Review step ───────────────────────────────────────────────────────────────

function ReviewStep({ template, basics, auth, endpoints, mappings, isPush }) {
  return (
    <Panel title="Review & create">
      <div style={{ display: "grid", gap: ".65rem", fontSize: ".9rem" }}>
        <div style={{ display: "flex", gap: ".5rem", alignItems: "center" }}>
          <strong>Template:</strong> {template?.name} <ConnectorTypeBadge template={template} />
        </div>
        <div><strong>Name:</strong> {basics.name || "—"}</div>
        {!isPush && <div><strong>Base URL:</strong> {basics.base_url || "—"}</div>}
        {!isPush && <div><strong>Connection mode:</strong> {basics.connection_mode}</div>}
        {!isPush && <div><strong>Auth type:</strong> {AUTH_TYPES[auth.auth_type] || auth.auth_type}</div>}
        {!isPush && <div><strong>Endpoints:</strong> {endpoints.length} configured</div>}
        {!isPush && mappings.length > 0 && <div><strong>Field mappings:</strong> {mappings.length} configured</div>}
        {isPush && basics.description && <div><strong>Description:</strong> {basics.description}</div>}
      </div>
    </Panel>
  );
}

// ── Main wizard ───────────────────────────────────────────────────────────────

export default function ConnectorWizardPage() {
  const { environmentId } = useParams();
  const [searchParams]    = useSearchParams();
  const navigate          = useNavigate();
  const toast             = useToast();

  const preselectedId = searchParams.get("templateId");

  const [templates, setTemplates]         = useState([]);
  const [templatesLoading, setTemplatesLoading] = useState(true);
  const [envName, setEnvName]             = useState("");

  const [selectedTemplate, setSelectedTemplate] = useState(null);
  const [step, setStep]                   = useState(0);

  const [basics, setBasics] = useState({
    name: "", base_url: "", connection_mode: "API", description: "",
  });
  const [auth, setAuth] = useState({
    auth_type: "NO_AUTH", headerName: "", username: "", tokenUrl: "",
    oauthClientId: "", apiKey: "", bearerToken: "", password: "", clientSecret: "",
  });
  const [endpoints, setEndpoints] = useState([
    { data_type: "alerts", method: "GET", path: "", schedule_interval: 60, enabled: true },
  ]);
  const [mappings, setMappings] = useState([]);

  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState("");

  useEffect(() => {
    environments.get(environmentId)
      .then((r) => setEnvName(r.data.name))
      .catch(() => {});

    connectors.listTemplates()
      .then((r) => {
        setTemplates(r.data);
        if (preselectedId) {
          const t = r.data.find((t) => t.id === preselectedId);
          if (t) {
            setSelectedTemplate(t);
            setBasics((prev) => ({ ...prev, connection_mode: defaultConnectionMode(t) }));
            setStep(1);
          }
        }
      })
      .catch(() => {})
      .finally(() => setTemplatesLoading(false));
  }, [environmentId, preselectedId]);

  const isPush = isPushConnector(selectedTemplate);
  const steps  = isPush ? pushSteps() : pullSteps();

  function selectTemplate(t) {
    setSelectedTemplate(t);
    setBasics((prev) => ({ ...prev, connection_mode: defaultConnectionMode(t) }));
  }

  function patchBasics(patch) { setBasics((prev) => ({ ...prev, ...patch })); }
  function patchAuth(patch)   { setAuth((prev) => ({ ...prev, ...patch })); }

  function canAdvance() {
    switch (step) {
      case 0: return !!selectedTemplate;
      case 1:
        if (!basics.name.trim()) return false;
        if (!isPush && !basics.base_url.trim()) return false;
        return true;
      case 2:
        if (isPush) return true;
        if (auth.auth_type === "API_KEY_HEADER" && !auth.apiKey) return false;
        if (auth.auth_type === "BEARER_TOKEN" && !auth.bearerToken) return false;
        if (auth.auth_type === "BASIC_AUTH" && (!auth.username || !auth.password)) return false;
        if (auth.auth_type === "OAUTH2_CLIENT_CREDENTIALS" && (!auth.tokenUrl || !auth.oauthClientId || !auth.clientSecret)) return false;
        return true;
      case 3:
        if (isPush) return true;
        if (endpoints.length === 0) return false;
        if (endpoints.some((ep) => !ep.path.trim())) return false;
        return true;
      default:
        return true;
    }
  }

  async function handleCreate() {
    setSubmitting(true);
    setSubmitError("");

    try {
      // 1. Create connector
      const connPayload = {
        connector_template_id: selectedTemplate.id,
        name: basics.name.trim(),
        connection_mode: isPush ? defaultConnectionMode(selectedTemplate) : basics.connection_mode,
      };
      if (!isPush && basics.base_url.trim()) connPayload.base_url = basics.base_url.trim();
      if (basics.description?.trim()) connPayload.description = basics.description.trim();

      const connRes = await environments.createConnector(environmentId, connPayload);
      const connId  = connRes.data.id;

      // 2. Auth profile (pull only)
      if (!isPush && auth.auth_type !== "NO_AUTH") {
        const authPayload = { auth_type: auth.auth_type };
        const hc = {};
        const sv = {};

        if (auth.auth_type === "API_KEY_HEADER") {
          hc.header_name = auth.headerName || "X-API-Key";
          if (auth.apiKey) sv.api_key = auth.apiKey;
        } else if (auth.auth_type === "BEARER_TOKEN") {
          if (auth.bearerToken) sv.bearer_token = auth.bearerToken;
        } else if (auth.auth_type === "BASIC_AUTH") {
          hc.username = auth.username;
          if (auth.password) sv.password = auth.password;
        } else if (auth.auth_type === "OAUTH2_CLIENT_CREDENTIALS") {
          authPayload.token_url = auth.tokenUrl;
          hc.client_id = auth.oauthClientId;
          if (auth.clientSecret) sv.client_secret = auth.clientSecret;
        }

        if (Object.keys(hc).length) authPayload.headers_config = hc;
        if (Object.keys(sv).length) authPayload.secret_values = sv;

        await connectors.createAuthProfile(connId, authPayload);
      }

      // 3. Endpoints (pull only)
      if (!isPush) {
        for (const ep of endpoints) {
          if (ep.path.trim()) {
            await connectors.createEndpoint(connId, {
              data_type: ep.data_type,
              method:    ep.method,
              path:      ep.path.trim(),
              schedule_interval: ep.schedule_interval || 60,
              enabled: true,
            });
          }
        }
      }

      // 4. Field mappings (pull only)
      if (!isPush) {
        for (const m of mappings) {
          if (m.source_field.trim() && m.target_field.trim()) {
            await connectors.createMapping(connId, {
              source_field: m.source_field.trim(),
              target_field: m.target_field.trim(),
              required: m.required || false,
            });
          }
        }
      }

      toast("Connector created successfully.", "success");
      navigate(`/admin/connectors/${connId}`, { replace: true });
    } catch (err) {
      setSubmitError(err.response?.data?.detail || "Failed to create connector.");
    } finally {
      setSubmitting(false);
    }
  }

  if (templatesLoading) {
    return (
      <AdminLayout>
        <div className="portal-page-grid"><LoadingState /></div>
      </AdminLayout>
    );
  }

  const isLastStep = step === steps.length - 1;

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow={envName ? `Environments / ${envName}` : "Environments"}
          title="New connector"
          actions={
            <button
              className="portal-button portal-button--secondary"
              onClick={() => navigate(`/admin/environments/${environmentId}`)}
            >
              Cancel
            </button>
          }
        />

        <StepIndicator steps={steps} current={step} />

        {/* Step content */}
        {step === 0 && (
          <TemplateStep templates={templates} selected={selectedTemplate} onSelect={selectTemplate} />
        )}
        {step === 1 && (
          <BasicsStep data={basics} onChange={patchBasics} isPush={isPush} />
        )}
        {step === 2 && !isPush && (
          <AuthStep data={auth} onChange={patchAuth} />
        )}
        {step === 2 && isPush && (
          <IngestInfoStep template={selectedTemplate} />
        )}
        {step === 3 && !isPush && (
          <EndpointsStep endpoints={endpoints} onChange={setEndpoints} />
        )}
        {step === 4 && !isPush && (
          <MappingsStep mappings={mappings} onChange={setMappings} />
        )}
        {isLastStep && (
          <ReviewStep
            template={selectedTemplate}
            basics={basics}
            auth={auth}
            endpoints={endpoints}
            mappings={mappings}
            isPush={isPush}
          />
        )}

        {submitError && (
          <div className="login-error" style={{ marginTop: "1rem" }}>{submitError}</div>
        )}

        <div style={{ display: "flex", gap: ".75rem", marginTop: "1.25rem" }}>
          {step > 0 && (
            <button
              className="portal-button portal-button--secondary"
              type="button"
              onClick={() => setStep((s) => s - 1)}
              disabled={submitting}
            >
              ← Back
            </button>
          )}
          {!isLastStep ? (
            <button
              className="portal-button portal-button--primary"
              type="button"
              onClick={() => setStep((s) => s + 1)}
              disabled={!canAdvance()}
            >
              Next →
            </button>
          ) : (
            <button
              className="portal-button portal-button--primary"
              type="button"
              onClick={handleCreate}
              disabled={submitting || !canAdvance()}
            >
              {submitting ? "Creating…" : "Create connector"}
            </button>
          )}
        </div>
      </div>
    </AdminLayout>
  );
}
