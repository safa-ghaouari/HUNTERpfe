import React, { useCallback, useEffect, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DataTable, DetailRow, EmptyState, ErrorState, FormField, FormInput,
  FormSelect, LoadingState, Panel, PortalPageHeader, StatusPill, useToast,
} from "../../../components/PortalShell";
import SecretInput from "../../../components/connectors/SecretInput";
import { ConnectorStatusBadge } from "../../../components/connectors/ConnectorTypeBadge";
import { AUTH_TYPES, isPushConnector } from "../../../utils/connectorUtils";
import { connectors } from "../../../services/connectorsApi";

function tc(v) {
  return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}
function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

const CONNECTOR_TABS = ["overview", "auth", "endpoints", "mappings", "health", "runs", "schedule"];
const AUTH_TYPE_OPTS = Object.entries(AUTH_TYPES).map(([value, label]) => ({ value, label }));

// ── Overview Tab ──────────────────────────────────────────────────────────────

const PUSH_INSTRUCTIONS = {
  SYSLOG:      "This connector listens for incoming syslog messages. Configure your device to send syslog to the HUNTER collector endpoint on the designated port.",
  WEBHOOK:     "This connector receives data via HTTP POST. Configure your source system to POST events to the HUNTER webhook endpoint URL shown in the Endpoints tab.",
  FILE_UPLOAD: "This connector ingests data from uploaded files. Use the client ingest API or drag-and-drop a JSON/CSV file from the client portal.",
};

const PUSH_MODES = new Set(["SYSLOG", "WEBHOOK", "FILE_UPLOAD", "MANUAL_IMPORT"]);

function OverviewTab({ connector, onTest, onRun, onCheckReachability, testing, running, checking, testResult }) {
  const isPush = PUSH_MODES.has(connector.connection_mode) ||
                 isPushConnector({ category: connector.connection_mode, description: connector.description });
  const pushInstructions = PUSH_INSTRUCTIONS[connector.connection_mode];

  return (
    <>
      <Panel
        title="Connector details"
        actions={
          <div style={{ display: "flex", gap: ".5rem" }}>
            {!isPush && (
              <button
                className="portal-button portal-button--secondary portal-button--sm"
                onClick={onCheckReachability}
                disabled={checking}
              >
                {checking ? "Checking…" : "Check reachability"}
              </button>
            )}
            {!isPush && (
              <button
                className="portal-button portal-button--secondary portal-button--sm"
                onClick={onTest}
                disabled={testing}
              >
                {testing ? "Testing…" : "Test connection"}
              </button>
            )}
            {!isPush && (
              <button
                className="portal-button portal-button--primary portal-button--sm"
                onClick={onRun}
                disabled={running}
              >
                {running ? "Running…" : "Run now"}
              </button>
            )}
          </div>
        }
      >
        <div className="detail-section">
          <DetailRow label="Name"         value={connector.name} />
          <DetailRow label="Status"       value={<ConnectorStatusBadge status={connector.status} />} />
          <DetailRow label="Mode"         value={tc(connector.connection_mode)} />
          {!isPush && <DetailRow label="Base URL" value={connector.base_url || "—"} mono />}
          <DetailRow label="Schedule"     value={connector.schedule_enabled ? `Every ${connector.schedule_interval_minutes} min` : "Disabled"} />
          <DetailRow label="Last tested"  value={fdt(connector.last_tested_at)} />
          <DetailRow label="Last success" value={fdt(connector.last_success_at)} />
          {connector.last_error && (
            <DetailRow label="Last error" value={connector.last_error} />
          )}
        </div>
      </Panel>
      {isPush && (
        <Panel title="Push-based connector — ingestion instructions">
          <p style={{ margin: 0, fontSize: ".9rem", lineHeight: 1.6, color: "var(--text-2)" }}>
            {pushInstructions || "This is a push-based connector. Data is sent to HUNTER by the source system rather than pulled on a schedule."}
          </p>
        </Panel>
      )}
      {testResult && (
        <Panel title="Test result">
          <pre style={{ margin: 0, fontSize: ".85rem", overflowX: "auto", whiteSpace: "pre-wrap" }}>
            {JSON.stringify(testResult, null, 2)}
          </pre>
        </Panel>
      )}
    </>
  );
}

// ── Auth Tab ──────────────────────────────────────────────────────────────────

function AuthTab({ connectorId }) {
  const toast = useToast();
  const [profile, setProfile]   = useState(null);
  const [loading, setLoading]   = useState(true);
  const [loadError, setLoadError] = useState("");
  const [editMode, setEditMode] = useState(false);

  const [authType, setAuthType]         = useState("NO_AUTH");
  const [headerName, setHeaderName]     = useState("");
  const [username, setUsername]         = useState("");
  const [tokenUrl, setTokenUrl]         = useState("");
  const [oauthClientId, setOauthClientId] = useState("");
  const [apiKey, setApiKey]             = useState("");
  const [bearerToken, setBearerToken]   = useState("");
  const [password, setPassword]         = useState("");
  const [clientSecret, setClientSecret] = useState("");
  const [saving, setSaving]             = useState(false);
  const [saveError, setSaveError]       = useState("");

  useEffect(() => {
    setLoading(true);
    connectors.getAuthProfile(connectorId)
      .then((r) => { setProfile(r.data); setLoadError(""); })
      .catch((e) => {
        if (e.response?.status === 404) {
          setProfile(null);
          setLoadError("");
        } else {
          setLoadError(e.response?.data?.detail || "Failed to load auth profile.");
        }
      })
      .finally(() => setLoading(false));
  }, [connectorId]);

  function startEdit() {
    if (profile) {
      setAuthType(profile.auth_type || "NO_AUTH");
      setHeaderName(profile.headers_config?.header_name || "");
      setUsername(profile.headers_config?.username || "");
      setTokenUrl(profile.token_url || "");
      setOauthClientId(profile.headers_config?.client_id || "");
    } else {
      setAuthType("NO_AUTH");
      setHeaderName("");
      setUsername("");
      setTokenUrl("");
      setOauthClientId("");
    }
    setApiKey(""); setBearerToken(""); setPassword(""); setClientSecret("");
    setSaveError("");
    setEditMode(true);
  }

  async function handleSave() {
    setSaving(true);
    setSaveError("");
    try {
      const payload = { auth_type: authType };
      const hc = {};
      const sv = {};

      if (authType === "API_KEY_HEADER") {
        hc.header_name = headerName || "X-API-Key";
        if (apiKey) sv.api_key = apiKey;
      } else if (authType === "BEARER_TOKEN") {
        if (bearerToken) sv.bearer_token = bearerToken;
      } else if (authType === "BASIC_AUTH") {
        hc.username = username;
        if (password) sv.password = password;
      } else if (authType === "OAUTH2_CLIENT_CREDENTIALS") {
        payload.token_url = tokenUrl;
        hc.client_id = oauthClientId;
        if (clientSecret) sv.client_secret = clientSecret;
      }

      if (Object.keys(hc).length) payload.headers_config = hc;
      if (Object.keys(sv).length) payload.secret_values = sv;

      const res = profile
        ? await connectors.updateAuthProfile(connectorId, payload)
        : await connectors.createAuthProfile(connectorId, payload);

      setProfile(res.data);
      setEditMode(false);
      toast("Auth profile saved.", "success");
    } catch (err) {
      setSaveError(err.response?.data?.detail || "Failed to save auth profile.");
    } finally {
      setSaving(false);
    }
  }

  if (loading) return <LoadingState />;
  if (loadError) return <ErrorState label="Could not load auth profile." detail={loadError} />;

  if (editMode) {
    return (
      <Panel
        title="Configure authentication"
        actions={
          <button
            className="portal-button portal-button--secondary portal-button--sm"
            onClick={() => setEditMode(false)}
          >
            Cancel
          </button>
        }
      >
        {saveError && <div className="login-error" style={{ marginBottom: "1rem" }}>{saveError}</div>}
        <FormField label="Auth type">
          <FormSelect value={authType} onChange={setAuthType} options={AUTH_TYPE_OPTS} />
        </FormField>

        {authType === "API_KEY_HEADER" && (
          <>
            <FormField label="Header name" hint="e.g. X-API-Key">
              <FormInput value={headerName} onChange={setHeaderName} placeholder="X-API-Key" />
            </FormField>
            <FormField label="API key" required>
              <SecretInput value={apiKey} onChange={setApiKey} placeholder="Enter API key" isSaved={false} />
            </FormField>
          </>
        )}

        {authType === "BEARER_TOKEN" && (
          <FormField label="Bearer token" required>
            <SecretInput value={bearerToken} onChange={setBearerToken} placeholder="Enter bearer token" isSaved={false} />
          </FormField>
        )}

        {authType === "BASIC_AUTH" && (
          <>
            <FormField label="Username" required>
              <FormInput value={username} onChange={setUsername} placeholder="username" />
            </FormField>
            <FormField label="Password" required>
              <SecretInput value={password} onChange={setPassword} placeholder="Enter password" isSaved={false} />
            </FormField>
          </>
        )}

        {authType === "OAUTH2_CLIENT_CREDENTIALS" && (
          <>
            <FormField label="Token URL" required>
              <FormInput value={tokenUrl} onChange={setTokenUrl} placeholder="https://auth.example.com/oauth/token" />
            </FormField>
            <FormField label="Client ID" required>
              <FormInput value={oauthClientId} onChange={setOauthClientId} placeholder="client-id" />
            </FormField>
            <FormField label="Client secret" required>
              <SecretInput value={clientSecret} onChange={setClientSecret} placeholder="Enter client secret" isSaved={false} />
            </FormField>
          </>
        )}

        {authType === "NO_AUTH" && (
          <div style={{ color: "var(--text-2)", fontSize: ".9rem", padding: ".5rem 0" }}>
            No authentication required.
          </div>
        )}

        <div style={{ display: "flex", gap: ".75rem", marginTop: "1rem" }}>
          <button
            className="portal-button portal-button--primary portal-button--sm"
            onClick={handleSave}
            disabled={saving}
          >
            {saving ? "Saving…" : "Save auth"}
          </button>
          <button
            className="portal-button portal-button--secondary portal-button--sm"
            onClick={() => setEditMode(false)}
          >
            Cancel
          </button>
        </div>
      </Panel>
    );
  }

  if (!profile) {
    return (
      <Panel title="Authentication">
        <EmptyState
          label="No auth configured."
          detail="Configure authentication to allow the connector to access the remote system."
        />
        <div style={{ marginTop: "1rem" }}>
          <button className="portal-button portal-button--primary portal-button--sm" onClick={startEdit}>
            Configure auth
          </button>
        </div>
      </Panel>
    );
  }

  return (
    <Panel
      title="Authentication"
      actions={
        <button className="portal-button portal-button--secondary portal-button--sm" onClick={startEdit}>
          Update auth
        </button>
      }
    >
      <div className="detail-section">
        <DetailRow label="Auth type"     value={AUTH_TYPES[profile.auth_type] || profile.auth_type} />
        {profile.vault_path && (
          <DetailRow label="Secret storage" value={<StatusPill tone="success">Stored in Vault</StatusPill>} />
        )}
        {profile.headers_config?.header_name && (
          <DetailRow label="Header name" value={profile.headers_config.header_name} />
        )}
        {profile.headers_config?.username && (
          <DetailRow label="Username" value={profile.headers_config.username} />
        )}
        {profile.headers_config?.client_id && (
          <DetailRow label="Client ID" value={profile.headers_config.client_id} />
        )}
        {profile.token_url && (
          <DetailRow label="Token URL" value={profile.token_url} mono />
        )}
        <DetailRow label="Configured" value={fdt(profile.created_at)} />
        <DetailRow label="Updated"    value={fdt(profile.updated_at)} />
      </div>
    </Panel>
  );
}

// ── Endpoints Tab ─────────────────────────────────────────────────────────────

function EndpointsTab({ connectorId }) {
  const [data, setData]       = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");

  const load = useCallback(() => {
    setLoading(true);
    connectors.listEndpoints(connectorId)
      .then((r) => { setData(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load endpoints."))
      .finally(() => setLoading(false));
  }, [connectorId]);

  useEffect(() => { load(); }, [load]);

  if (loading) return <LoadingState />;
  if (error)   return <ErrorState label="Could not load endpoints." detail={error} onRetry={load} />;

  return (
    <Panel title={`${data.length} endpoint${data.length !== 1 ? "s" : ""}`}>
      {data.length === 0 ? (
        <EmptyState label="No endpoints configured." />
      ) : (
        <DataTable
          rowKey="id"
          rows={data}
          columns={[
            { key: "data_type",        label: "Data type" },
            { key: "method",           label: "Method" },
            { key: "path",             label: "Path" },
            { key: "schedule_interval", label: "Interval", render: (v) => v ? `${v} min` : "—" },
            { key: "enabled",          label: "Enabled",  render: (v) => (
              <StatusPill tone={v ? "success" : "neutral"}>{v ? "Yes" : "No"}</StatusPill>
            )},
          ]}
        />
      )}
    </Panel>
  );
}

// ── Mappings Tab ──────────────────────────────────────────────────────────────

function MappingsTab({ connectorId }) {
  const [data, setData]       = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");

  const load = useCallback(() => {
    setLoading(true);
    connectors.listMappings(connectorId)
      .then((r) => { setData(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load mappings."))
      .finally(() => setLoading(false));
  }, [connectorId]);

  useEffect(() => { load(); }, [load]);

  if (loading) return <LoadingState />;
  if (error)   return <ErrorState label="Could not load mappings." detail={error} onRetry={load} />;

  return (
    <Panel title={`${data.length} field mapping${data.length !== 1 ? "s" : ""}`}>
      {data.length === 0 ? (
        <EmptyState label="No field mappings." detail="Defaults will be used for this connector." />
      ) : (
        <DataTable
          rowKey="id"
          rows={data}
          columns={[
            { key: "source_field",   label: "Source field" },
            { key: "target_field",   label: "Target field" },
            { key: "transform_rule", label: "Transform",   render: (v) => v || "—" },
            { key: "required",       label: "Required",    render: (v) => v ? "Yes" : "No" },
          ]}
        />
      )}
    </Panel>
  );
}

// ── Health Tab ────────────────────────────────────────────────────────────────

function HealthTab({ connectorId }) {
  const [health, setHealth]   = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");

  const load = useCallback(() => {
    setLoading(true);
    connectors.health(connectorId)
      .then((r) => { setHealth(r.data); setError(""); })
      .catch((e) => {
        if (e.response?.status === 404) { setHealth(null); setError(""); }
        else setError(e.response?.data?.detail || "Failed to load health data.");
      })
      .finally(() => setLoading(false));
  }, [connectorId]);

  useEffect(() => { load(); }, [load]);

  if (loading) return <LoadingState />;
  if (error)   return <ErrorState label="Could not load health data." detail={error} onRetry={load} />;
  if (!health) {
    return (
      <Panel title="Health">
        <EmptyState
          label="No health data yet."
          detail="Run or test the connector to generate health records."
        />
      </Panel>
    );
  }

  const statusTone = { healthy: "success", degraded: "warning", unhealthy: "critical" }[health.status] || "neutral";

  return (
    <Panel title="Connector health">
      <div className="detail-section">
        <DetailRow label="Status"               value={<StatusPill tone={statusTone}>{tc(health.status)}</StatusPill>} />
        <DetailRow label="Consecutive failures" value={String(health.consecutive_failures ?? 0)} />
        <DetailRow label="Avg latency (ms)"     value={health.average_latency_ms != null ? String(health.average_latency_ms) : "—"} />
        <DetailRow label="Last success"         value={fdt(health.last_success_at)} />
        <DetailRow label="Last failure"         value={fdt(health.last_failure_at)} />
        {health.last_error && <DetailRow label="Last error" value={health.last_error} />}
        <DetailRow label="Checked at"           value={fdt(health.checked_at)} />
      </div>
    </Panel>
  );
}

// ── Runs Tab ──────────────────────────────────────────────────────────────────

const PER_PAGE = 20;

function RunsTab({ connectorId }) {
  const [data, setData]       = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [page, setPage]       = useState(1);

  const load = useCallback((p) => {
    setLoading(true);
    connectors.listRuns(connectorId, { skip: (p - 1) * PER_PAGE, limit: PER_PAGE })
      .then((r) => { setData(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load runs."))
      .finally(() => setLoading(false));
  }, [connectorId]);

  useEffect(() => { load(page); }, [load, page]);

  if (loading) return <LoadingState />;
  if (error)   return <ErrorState label="Could not load runs." detail={error} onRetry={() => load(page)} />;

  return (
    <Panel title="Run history">
      {data.length === 0 && page === 1 ? (
        <EmptyState label="No runs yet." detail="Trigger a run or enable the schedule to see history here." />
      ) : (
        <>
          <DataTable
            rowKey="id"
            rows={data}
            columns={[
              { key: "started_at",        label: "Started",   render: fdt },
              { key: "finished_at",       label: "Finished",  render: fdt },
              { key: "status",            label: "Status",    render: (v) => <ConnectorStatusBadge status={v} /> },
              { key: "records_collected", label: "Collected", render: (v) => v ?? "—" },
              { key: "records_failed",    label: "Failed",    render: (v) => v ?? "—" },
              { key: "error_message",     label: "Error",     render: (v) => v || "—" },
            ]}
          />
          {data.length === PER_PAGE && (
            <div style={{ marginTop: "1rem", display: "flex", gap: ".5rem" }}>
              {page > 1 && (
                <button
                  className="portal-button portal-button--secondary portal-button--sm"
                  onClick={() => setPage((p) => p - 1)}
                >
                  ← Newer
                </button>
              )}
              <button
                className="portal-button portal-button--secondary portal-button--sm"
                onClick={() => setPage((p) => p + 1)}
              >
                Older →
              </button>
            </div>
          )}
        </>
      )}
    </Panel>
  );
}

// ── Schedule Tab ──────────────────────────────────────────────────────────────

function ScheduleTab({ connector, onRefresh }) {
  const toast = useToast();
  const [intervalMins, setIntervalMins] = useState(String(connector.schedule_interval_minutes || 60));
  const [saving, setSaving]             = useState(false);
  const [error, setError]               = useState("");

  async function handleEnable() {
    const mins = parseInt(intervalMins, 10);
    if (!mins || mins < 1) { setError("Interval must be at least 1 minute."); return; }
    setSaving(true);
    setError("");
    try {
      await connectors.enableSchedule(connector.id, { schedule_interval_minutes: mins });
      toast("Schedule enabled.", "success");
      onRefresh();
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to enable schedule.");
    } finally {
      setSaving(false);
    }
  }

  async function handleDisable() {
    setSaving(true);
    setError("");
    try {
      await connectors.disableSchedule(connector.id);
      toast("Schedule disabled.", "success");
      onRefresh();
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to disable schedule.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <Panel title="Schedule">
      {error && <div className="login-error" style={{ marginBottom: "1rem" }}>{error}</div>}
      <div className="detail-section">
        <DetailRow label="Enabled"  value={connector.schedule_enabled ? "Yes" : "No"} />
        <DetailRow label="Interval" value={connector.schedule_interval_minutes ? `${connector.schedule_interval_minutes} minutes` : "—"} />
        <DetailRow label="Last run" value={fdt(connector.last_run_at)} />
        <DetailRow label="Next run" value={fdt(connector.next_run_at)} />
      </div>

      <div style={{ marginTop: "1.25rem" }}>
        {!connector.schedule_enabled ? (
          <div style={{ display: "flex", gap: ".75rem", alignItems: "flex-end" }}>
            <FormField label="Interval (minutes)">
              <FormInput
                type="number"
                value={intervalMins}
                onChange={setIntervalMins}
                placeholder="60"
              />
            </FormField>
            <button
              className="portal-button portal-button--primary portal-button--sm"
              onClick={handleEnable}
              disabled={saving}
              style={{ marginBottom: ".4rem" }}
            >
              {saving ? "Enabling…" : "Enable schedule"}
            </button>
          </div>
        ) : (
          <button
            className="portal-button portal-button--secondary portal-button--sm"
            onClick={handleDisable}
            disabled={saving}
          >
            {saving ? "Disabling…" : "Disable schedule"}
          </button>
        )}
      </div>
    </Panel>
  );
}

// ── Main page ─────────────────────────────────────────────────────────────────

export default function ConnectorDetailPage() {
  const { connectorId } = useParams();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const toast = useToast();

  const [connector, setConnector] = useState(null);
  const [loading, setLoading]     = useState(true);
  const [error, setError]         = useState("");
  const [testing, setTesting]     = useState(false);
  const [running, setRunning]     = useState(false);
  const [checking, setChecking]   = useState(false);
  const [testResult, setTestResult] = useState(null);

  const tabParam   = searchParams.get("tab");
  const [activeTab, setActiveTab] = useState(
    CONNECTOR_TABS.includes(tabParam) ? tabParam : "overview"
  );

  function selectTab(tab) {
    setActiveTab(tab);
    setTestResult(null);
    setSearchParams(tab !== "overview" ? { tab } : {}, { replace: true });
  }

  const loadConnector = useCallback(() => {
    setLoading(true);
    connectors.get(connectorId)
      .then((r) => { setConnector(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Connector not found."))
      .finally(() => setLoading(false));
  }, [connectorId]);

  useEffect(() => { loadConnector(); }, [loadConnector]);

  async function handleTest() {
    setTesting(true);
    setTestResult(null);
    try {
      const r = await connectors.test(connectorId);
      setTestResult(r.data);
      toast("Test completed.", "success");
    } catch (err) {
      setTestResult({ error: err.response?.data?.detail || "Test failed." });
      toast("Test failed.", "error");
    } finally {
      setTesting(false);
    }
  }

  async function handleRun() {
    setRunning(true);
    try {
      await connectors.run(connectorId);
      toast("Connector run triggered.", "success");
    } catch (err) {
      toast(err.response?.data?.detail || "Failed to run connector.", "error");
    } finally {
      setRunning(false);
    }
  }

  async function handleCheckReachability() {
    setChecking(true);
    setTestResult(null);
    try {
      const r = await connectors.checkReachability(connectorId);
      setTestResult(r.data);
      toast(r.data.success ? "Network reachable." : "Network unreachable.", r.data.success ? "success" : "error");
    } catch (err) {
      const msg = err.response?.data?.detail || "Reachability check failed.";
      setTestResult({ success: false, step: "network_access", message: msg });
      toast(msg, "error");
    } finally {
      setChecking(false);
    }
  }

  if (loading) {
    return (
      <AdminLayout>
        <div className="portal-page-grid"><LoadingState /></div>
      </AdminLayout>
    );
  }

  if (error || !connector) {
    return (
      <AdminLayout>
        <div className="portal-page-grid">
          <ErrorState label="Could not load connector." detail={error} onRetry={loadConnector} />
        </div>
      </AdminLayout>
    );
  }

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Connectors"
          title={connector.name}
          subtitle={`${tc(connector.connection_mode)} · ${connector.base_url || "push-based"}`}
          actions={
            connector.environment_id && (
              <button
                className="portal-button portal-button--secondary"
                onClick={() => navigate(`/admin/environments/${connector.environment_id}`)}
              >
                ← Back to environment
              </button>
            )
          }
        />

        <div style={{ display: "flex", gap: ".4rem", flexWrap: "wrap" }}>
          {CONNECTOR_TABS.map((tab) => (
            <button
              key={tab}
              className={`portal-button ${activeTab === tab ? "portal-button--primary" : "portal-button--secondary"}`}
              onClick={() => selectTab(tab)}
            >
              {tc(tab)}
            </button>
          ))}
        </div>

        {activeTab === "overview"  && (
          <OverviewTab
            connector={connector}
            onTest={handleTest}
            onRun={handleRun}
            onCheckReachability={handleCheckReachability}
            testing={testing}
            running={running}
            checking={checking}
            testResult={testResult}
          />
        )}
        {activeTab === "auth"      && <AuthTab connectorId={connectorId} />}
        {activeTab === "endpoints" && <EndpointsTab connectorId={connectorId} />}
        {activeTab === "mappings"  && <MappingsTab connectorId={connectorId} />}
        {activeTab === "health"    && <HealthTab connectorId={connectorId} />}
        {activeTab === "runs"      && <RunsTab connectorId={connectorId} />}
        {activeTab === "schedule"  && <ScheduleTab connector={connector} onRefresh={loadConnector} />}
      </div>
    </AdminLayout>
  );
}
