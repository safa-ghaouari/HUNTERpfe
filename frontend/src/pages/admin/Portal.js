import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Navigate, useNavigate, useParams } from "react-router-dom";
import PortalShell, {
  ActionMenu, ConfirmDialog, DataTable, DetailRow, Drawer, EmptyState,
  ErrorState, FilterSelect, FormField, FormInput, FormSelect, FormTextarea,
  Icon, LoadingState, Modal, Pagination, Panel, PortalPageHeader, SearchBar,
  StatCard, StatusPill, usePortalUi, useToast,
} from "../../components/PortalShell";
import { useAuth } from "../../contexts/AuthContext";
import { alerts, auditLogs, clients, collections, correlation, dashboards, hunting, iocs, notifications, openvas, platform, redirection, reports, secureworks, sourceHealth, sources } from "../../services/api";

// ─── Nav ──────────────────────────────────────────────────────────────────────
const ADMIN_ITEMS = [
  { key: "dashboard", label: "Overview", icon: "dashboard", section: "main" },
  { key: "launch", label: "Launch Center", icon: "launch", section: "main" },
  { key: "clients", label: "Clients", icon: "clients", section: "operations" },
  { key: "sources", label: "Sources", icon: "sources", section: "operations" },
  { key: "collections", label: "Collections", icon: "collections", section: "operations" },
  { key: "secureworks", label: "Secureworks XDR", icon: "sources", section: "integrations" },
  { key: "openvas", label: "OpenVAS", icon: "sources", section: "integrations" },
  { key: "source_health", label: "Source Health", icon: "platform", section: "integrations" },
  { key: "jobs", label: "Hunting Jobs", icon: "jobs", section: "intelligence" },
  { key: "iocs", label: "IoC Center", icon: "iocs", section: "intelligence" },
  { key: "correlation", label: "Correlation", icon: "jobs", section: "intelligence" },
  { key: "alerts", label: "Alerts", icon: "alerts", section: "intelligence" },
  { key: "reports", label: "Reports", icon: "reports", section: "intelligence" },
  { key: "redirection", label: "Redirection", icon: "alerts", section: "response" },
  { key: "audit_logs", label: "Audit Logs", icon: "platform", section: "system" },
  { key: "platform", label: "Platform", icon: "platform", section: "system" },
];

// ─── Shared helpers ───────────────────────────────────────────────────────────
function tc(v) {
  return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}
function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }
function fd(v) { return v ? new Date(v).toLocaleDateString() : "—"; }
function fdur(a, b) {
  if (!a || !b) return "—";
  const s = Math.round((new Date(b) - new Date(a)) / 1000);
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
}
function fsize(v) {
  if (!v) return "—";
  if (v < 1024) return `${v} B`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
  return `${(v / (1024 * 1024)).toFixed(1)} MB`;
}
function severityTone(v) {
  return { critical: "critical", high: "warning", medium: "info", low: "success", info: "neutral" }[v] || "neutral";
}
function statusTone(v) {
  return { failed: "critical", cancelled: "critical", pending: "warning", running: "info",
    investigating: "info", resolved: "success", false_positive: "neutral", inactive: "neutral",
    generating: "warning", ready: "success" }[v] || "neutral";
}

const PER_PAGE = 25;

const HUNT_CATEGORY_OPTIONS = [
  { id: "ransomware", label: "Ransomware", seed: "ransomware" },
  { id: "apt", label: "APT / Nation-State", seed: "nation-state intrusion" },
  { id: "phishing", label: "Phishing", seed: "phishing" },
  { id: "c2", label: "C2 / Beaconing", seed: "command-and-control beaconing" },
  { id: "lateral", label: "Lateral Movement", seed: "lateral movement" },
  { id: "credential", label: "Credential Theft", seed: "credential theft" },
  { id: "exfiltration", label: "Exfiltration", seed: "data exfiltration" },
  { id: "malware", label: "Malware / Implants", seed: "malware implants" },
  { id: "vulnerability", label: "Vulnerability", seed: "vulnerability exploitation" },
  { id: "insider", label: "Insider Threat", seed: "insider threat" },
  { id: "supply_chain", label: "Supply Chain", seed: "supply chain compromise" },
  { id: "cloud", label: "Cloud Misconfiguration", seed: "cloud misconfiguration" },
];

const LAUNCH_PRESETS = [
  {
    id: "ransomware_hunt",
    label: "Ransomware Hunt",
    icon: "alerts",
    accent: "var(--red)",
    type: "full_hunt",
    categories: ["ransomware", "lateral", "credential"],
    seedText: "Track ransomware precursors, beaconing, credential theft, and lateral movement across the tenant scope.",
    periodDays: 7,
  },
  {
    id: "phishing_sweep",
    label: "Phishing Sweep",
    icon: "collections",
    accent: "var(--amber)",
    type: "full_hunt",
    categories: ["phishing", "credential", "cloud"],
    seedText: "Review phishing infrastructure, credential harvesting, suspicious redirect chains, and mailbox abuse.",
    periodDays: 5,
  },
  {
    id: "apt_refresh",
    label: "APT IoC Refresh",
    icon: "iocs",
    accent: "var(--purple)",
    type: "collection",
    categories: ["apt", "c2", "malware"],
    seedText: "Refresh source intelligence and collect fresh APT-aligned indicators for correlation.",
    periodDays: 14,
  },
  {
    id: "correlation_pass",
    label: "Correlation Pass",
    icon: "jobs",
    accent: "var(--blue)",
    type: "correlation",
    categories: ["c2", "exfiltration", "malware"],
    seedText: "Cross-match recent indicators, alerts, and extracted entities across active feeds.",
    periodDays: 7,
  },
  {
    id: "report_followup",
    label: "Report Follow-up",
    icon: "reports",
    accent: "var(--teal)",
    type: "report_gen",
    categories: ["ransomware", "phishing"],
    seedText: "Package the latest hunt findings into a client-ready intelligence report.",
    periodDays: 7,
  },
];

const OPERATION_TYPES = [
  {
    id: "full_hunt",
    label: "Full Threat Hunt",
    description: "Collect, extract, correlate, score alerts, and generate a report.",
    icon: "launch",
    accent: "var(--teal)",
  },
  {
    id: "collection",
    label: "Intelligence Collection",
    description: "Pull and ingest source data from the configured threat feeds.",
    icon: "collections",
    accent: "var(--blue)",
  },
  {
    id: "nlp",
    label: "NLP Extraction",
    description: "Extract entities and candidate indicators from the hunt seed.",
    icon: "jobs",
    accent: "var(--amber)",
  },
  {
    id: "correlation",
    label: "Correlation Pass",
    description: "Match entities across sources, hunts, and alert evidence.",
    icon: "iocs",
    accent: "var(--purple)",
  },
  {
    id: "report_gen",
    label: "Report Generation",
    description: "Build a threat hunt report from the collected investigation output.",
    icon: "reports",
    accent: "var(--teal)",
  },
];

const PIPELINE_STAGES = [
  {
    key: "collection",
    label: "Collection",
    description: "Feed ingestion and client scope alignment",
    enabledBy: ["full_hunt", "collection"],
  },
  {
    key: "nlp",
    label: "NLP",
    description: "Entity extraction and seed parsing",
    enabledBy: ["full_hunt", "nlp"],
  },
  {
    key: "correlation",
    label: "Correlation",
    description: "Cross-source IoC matching and scoring",
    enabledBy: ["full_hunt", "correlation"],
  },
  {
    key: "alerts",
    label: "Alerts",
    description: "Alert promotion and TheHive handoff",
    enabledBy: ["full_hunt"],
  },
  {
    key: "report",
    label: "Report",
    description: "PDF generation and client delivery",
    enabledBy: ["full_hunt", "report_gen"],
  },
];

function pct(value, total) {
  if (!total) return 0;
  return Math.round((value / total) * 100);
}

function buildThemeFromCategories(categoryIds) {
  return categoryIds
    .map((id) => HUNT_CATEGORY_OPTIONS.find((category) => category.id === id)?.seed)
    .filter(Boolean)
    .join(", ");
}

function sortNewest(items) {
  return [...items].sort((a, b) => new Date(b.created_at || 0) - new Date(a.created_at || 0));
}

function formatMetricValue(metric) {
  if (!metric || metric.value == null) return "No data";
  if (metric.unit === "boolean") return Number(metric.value) > 0 ? "Up" : "Down";
  if (metric.unit === "req/s") return `${Number(metric.value).toFixed(3)} req/s`;
  if (metric.unit === "ms") return `${Number(metric.value).toFixed(1)} ms`;
  if (metric.unit === "%") return `${Number(metric.value).toFixed(1)}%`;
  if (metric.unit === "cores") return `${Number(metric.value).toFixed(3)} cores`;
  if (metric.unit === "bytes") return fsize(Number(metric.value));
  return `${metric.value}${metric.unit ? ` ${metric.unit}` : ""}`;
}

function metricPillTone(status) {
  return { ok: "success", warn: "warning", err: "critical" }[status] || "neutral";
}

function metricCardTone(status, index) {
  if (status === "err") return "red";
  if (status === "warn") return "amber";
  return ["teal", "ice", "purple", "teal"][index % 4];
}

function grafanaPublicUrl(grafana) {
  return grafana?.url || "/grafana/d/hunter-platform-ops";
}

// ─── Dashboard ────────────────────────────────────────────────────────────────
function GrafanaOperationsPanel({ observability, loading, error, compact = false }) {
  const metrics = observability?.metrics || [];
  const targets = observability?.targets || [];
  const slowHandlers = observability?.latency_by_handler || [];
  const grafanaHref = grafanaPublicUrl(observability?.grafana);
  const grafanaEmbedUrl = observability?.grafana?.embed_url;

  return (
    <Panel
      title="Grafana Operations"
      subtitle="Live stats from the provisioned Grafana dashboard and its Prometheus datasource."
      actions={<a className="portal-button portal-button--secondary" href={grafanaHref} target="_blank" rel="noreferrer">Open Grafana</a>}
    >
      {loading ? <LoadingState label="Loading Grafana metrics..." /> : (
        <div className="grafana-ops">
          {error ? <div className="config-note config-note--warn">{error}</div> : null}
          {observability?.errors?.length ? (
            <div className="config-note config-note--warn">
              Some Prometheus queries did not return data: {observability.errors.join(", ")}
            </div>
          ) : null}
          <div className="grafana-metrics-grid">
            {metrics.map((metric, index) => (
              <StatCard
                key={metric.key}
                label={metric.label}
                value={formatMetricValue(metric)}
                tone={metricCardTone(metric.status, index)}
                detail={metric.detail}
              />
            ))}
          </div>
          {grafanaEmbedUrl ? (
            <iframe
              className="grafana-panel-frame"
              title="Grafana API request rate"
              src={grafanaEmbedUrl}
            />
          ) : null}
          {!compact ? (
            <div className="grafana-detail-grid">
              <div className="grafana-detail-block">
                <div className="grafana-detail-title">Scrape Targets</div>
                {targets.length === 0 ? <EmptyState label="No Prometheus targets returned." /> : (
                  <div className="grafana-target-list">
                    {targets.map((target) => (
                      <div className="grafana-target-row" key={target.job}>
                        <span>{target.job}</span>
                        <StatusPill tone={metricPillTone(target.status)}>{target.status === "ok" ? "Up" : "Down"}</StatusPill>
                      </div>
                    ))}
                  </div>
                )}
              </div>
              <div className="grafana-detail-block">
                <div className="grafana-detail-title">Slowest Handlers</div>
                {slowHandlers.length === 0 ? <EmptyState label="No latency series yet." /> : (
                  <div className="grafana-target-list">
                    {slowHandlers.map((handler) => (
                      <div className="grafana-target-row" key={handler.handler}>
                        <span>{handler.handler}</span>
                        <code>{Number(handler.latency_p95_ms).toFixed(1)} ms</code>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          ) : null}
        </div>
      )}
    </Panel>
  );
}

function ThreatFlowConstellation({ clientsCount, sourcesCount, runningJobs, openAlerts }) {
  const nodes = [
    { id: "sources", x: 120, y: 150, label: "Sources", value: `${sourcesCount}`, tone: "var(--blue)" },
    { id: "collection", x: 290, y: 90, label: "Collection", value: "Live", tone: "var(--teal)" },
    { id: "nlp", x: 290, y: 220, label: "NLP", value: "Parse", tone: "var(--amber)" },
    { id: "correlation", x: 470, y: 150, label: "Correlation", value: `${runningJobs} jobs`, tone: "var(--purple)" },
    { id: "alerts", x: 650, y: 90, label: "Alerts", value: `${openAlerts} open`, tone: "var(--red)" },
    { id: "clients", x: 650, y: 220, label: "Clients", value: `${clientsCount} tenants`, tone: "var(--teal)" },
    { id: "report", x: 810, y: 150, label: "Report", value: "PDF", tone: "var(--blue)" },
  ];
  const links = [
    ["sources", "collection"],
    ["sources", "nlp"],
    ["collection", "correlation"],
    ["nlp", "correlation"],
    ["correlation", "alerts"],
    ["correlation", "clients"],
    ["alerts", "report"],
    ["clients", "report"],
  ];
  const nodeMap = Object.fromEntries(nodes.map((node) => [node.id, node]));

  return (
    <section className="constellation-panel">
      <div className="constellation-panel__header">
        <div>
          <div className="constellation-panel__title">Threat Flow Constellation</div>
          <div className="panel__header-copy">Live pipeline across feeds, hunts, alerts, and client delivery.</div>
        </div>
        <div className="constellation-panel__badges">
          <StatusPill tone="info">{sourcesCount} sources</StatusPill>
          <StatusPill tone={openAlerts ? "critical" : "success"}>{openAlerts} open alerts</StatusPill>
        </div>
      </div>
      <svg className="constellation-svg" viewBox="0 0 900 340" role="img" aria-label="Threat flow constellation">
        <defs>
          <pattern id="constellation-grid" width="40" height="40" patternUnits="userSpaceOnUse">
            <path d="M 40 0 L 0 0 0 40" fill="none" stroke="rgba(255,255,255,0.04)" />
          </pattern>
        </defs>
        <rect width="900" height="340" fill="url(#constellation-grid)" />
        {links.map(([from, to]) => (
          <line
            key={`${from}-${to}`}
            x1={nodeMap[from].x}
            y1={nodeMap[from].y}
            x2={nodeMap[to].x}
            y2={nodeMap[to].y}
            stroke="rgba(90, 120, 152, 0.35)"
            strokeWidth="1.5"
          />
        ))}
        {nodes.map((node) => (
          <g key={node.id} transform={`translate(${node.x}, ${node.y})`}>
            <circle r="30" fill="rgba(9, 22, 36, 0.92)" stroke={node.tone} strokeWidth="2" />
            <circle r="7" fill={node.tone} opacity="0.95" />
            <text x="0" y="54" textAnchor="middle" fill="var(--text-1)" fontSize="13" fontWeight="700">
              {node.label}
            </text>
            <text x="0" y="72" textAnchor="middle" fill="var(--text-2)" fontSize="11">
              {node.value}
            </text>
          </g>
        ))}
      </svg>
    </section>
  );
}

function AdminDashboardView({ navTo }) {
  const { tweaks } = usePortalUi();
  const [data, setData] = useState({ clients: [], sources: [], jobs: [], alerts: [], iocs: [], reports: [] });
  const [loading, setLoading] = useState(true);
  const [observability, setObservability] = useState(null);
  const [observabilityLoading, setObservabilityLoading] = useState(true);
  const [observabilityError, setObservabilityError] = useState("");

  useEffect(() => {
    Promise.all([
      clients.list(), sources.list(), hunting.list(), alerts.list(), iocs.list({ limit: 8 }), reports.list(),
    ]).then(([c, s, j, a, i, r]) => {
      setData({ clients: c.data, sources: s.data, jobs: j.data, alerts: a.data, iocs: i.data, reports: r.data });
    }).finally(() => setLoading(false));

    platform.observability()
      .then((response) => {
        setObservability(response.data);
        setObservabilityError("");
      })
      .catch((error) => setObservabilityError(error.response?.data?.detail || "Could not load Grafana metrics."))
      .finally(() => setObservabilityLoading(false));
  }, []);

  const stats = useMemo(() => ({
    clients: data.clients.length,
    sources: data.sources.length,
    runningJobs: data.jobs.filter((j) => j.status === "running").length,
    failedSources: data.sources.filter((s) => s.consecutive_failures > 0).length,
    openAlerts: data.alerts.filter((a) => a.status === "open").length,
    criticalAlerts: data.alerts.filter((a) => a.severity === "critical").length,
  }), [data]);

  if (loading) return <LoadingState />;

  return (
    <div className="portal-page-grid">
      <PortalPageHeader
        eyebrow="SOC Overview"
        title="Mission Control"
        subtitle="Live platform view — tenants, intelligence ingestion, hunting jobs, analyst outputs."
        actions={
          <button className="portal-button portal-button--primary" onClick={() => navTo("launch")}>
            + Launch Hunt
          </button>
        }
      />

      <div className="stats-grid">
        <StatCard label="Active Clients" value={stats.clients} tone="teal" detail="Tenant accounts onboarded" />
        <StatCard label="Intel Sources" value={stats.sources} tone="ice" detail={stats.failedSources ? `${stats.failedSources} need attention` : "All healthy"} />
        <StatCard label="Running Jobs" value={stats.runningJobs} tone="amber" detail="Collection & hunt execution" />
        <StatCard label="Open Alerts" value={stats.openAlerts} tone="red" detail={`${stats.criticalAlerts} critical`} />
      </div>

      <GrafanaOperationsPanel
        observability={observability}
        loading={observabilityLoading}
        error={observabilityError}
        compact
      />

      {tweaks?.showConstellation !== false ? (
        <ThreatFlowConstellation
          clientsCount={stats.clients}
          sourcesCount={stats.sources}
          runningJobs={stats.runningJobs}
          openAlerts={stats.openAlerts}
        />
      ) : null}

      <div className="dashboard-grid">
        <Panel title="Recent Hunting Jobs" subtitle="Latest orchestration activity"
          actions={<button className="portal-button portal-button--secondary" onClick={() => navTo("jobs")}>View all</button>}>
          {data.jobs.length === 0 ? <EmptyState label="No jobs yet." /> : (
            <DataTable rowKey="id" rows={data.jobs.slice(0, 6)} columns={[
              { key: "id", label: "Job", render: (v) => <code>{String(v).slice(0, 8)}</code> },
              { key: "type", label: "Type", render: (v) => tc(v) },
              { key: "status", label: "Status", render: (v) => <StatusPill tone={statusTone(v)}>{tc(v)}</StatusPill> },
              { key: "created_at", label: "Created", render: fdt },
            ]} />
          )}
        </Panel>

        <Panel title="Source Health" subtitle="Collection reliability snapshot"
          actions={<button className="portal-button portal-button--secondary" onClick={() => navTo("sources")}>Manage</button>}>
          {data.sources.length === 0 ? <EmptyState label="No sources configured." /> : (
            <DataTable rowKey="id" rows={data.sources.slice(0, 6)} columns={[
              { key: "name", label: "Source" },
              { key: "type", label: "Type", render: (v) => tc(v) },
              { key: "is_active", label: "Health", render: (_, r) => (
                <StatusPill tone={!r.is_active ? "critical" : r.consecutive_failures ? "warning" : "success"}>
                  {!r.is_active ? "Disabled" : r.consecutive_failures ? `${r.consecutive_failures} failures` : "Healthy"}
                </StatusPill>
              )},
              { key: "last_polled_at", label: "Last Poll", render: fdt },
            ]} />
          )}
        </Panel>

        <Panel title="Alert Queue" subtitle="Most recent across tenants"
          actions={<button className="portal-button portal-button--secondary" onClick={() => navTo("alerts")}>Triage</button>}>
          {data.alerts.length === 0 ? <EmptyState label="No alerts." /> : (
            <DataTable rowKey="id" rows={data.alerts.slice(0, 6)} columns={[
              { key: "title", label: "Alert" },
              { key: "severity", label: "Severity", render: (v) => <StatusPill tone={severityTone(v)}>{tc(v)}</StatusPill> },
              { key: "status", label: "Workflow", render: (v) => <StatusPill tone={statusTone(v)}>{tc(v)}</StatusPill> },
              { key: "created_at", label: "Created", render: fdt },
            ]} />
          )}
        </Panel>

        <Panel title="Newest IoCs" subtitle="Latest extracted indicators"
          actions={<button className="portal-button portal-button--secondary" onClick={() => navTo("iocs")}>View all</button>}>
          {data.iocs.length === 0 ? <EmptyState label="No IoCs yet." /> : (
            <DataTable rowKey="id" rows={data.iocs} columns={[
              { key: "value", label: "Indicator" },
              { key: "type", label: "Type", render: (v) => tc(v) },
              { key: "severity", label: "Severity", render: (v) => <StatusPill tone={severityTone(v)}>{tc(v)}</StatusPill> },
              { key: "first_seen_at", label: "First Seen", render: fdt },
            ]} />
          )}
        </Panel>
      </div>
    </div>
  );
}

// ─── Clients ──────────────────────────────────────────────────────────────────
function ClientForm({ initial, onSubmit, onCancel, submitting }) {
  const [form, setForm] = useState({
    name: initial?.name || "", vpn_ip: initial?.vpn_ip || "",
    api_key: "", connection_type: initial?.connection_type || "",
    openvas_url: initial?.openvas_url || "", openvas_username: "", openvas_password: "",
    secureworks_url: initial?.secureworks_url || "", secureworks_client_id: "", secureworks_client_secret: "",
  });
  const set = (k) => (v) => setForm((p) => ({ ...p, [k]: v }));

  const CONNECTION_TYPES = [
    { value: "openvas", label: "OpenVAS" },
    { value: "secureworks", label: "Secureworks" },
    { value: "onpremise", label: "On-Premise" },
  ];

  return (
    <form onSubmit={(e) => { e.preventDefault(); onSubmit(form); }}>
      <div className="form-grid form-grid--2">
        <FormField label="Client Name" required><FormInput value={form.name} onChange={set("name")} placeholder="Acme Corp" /></FormField>
        <FormField label="VPN IP"><FormInput value={form.vpn_ip} onChange={set("vpn_ip")} placeholder="10.0.0.1" /></FormField>
      </div>
      {!initial && (
        <FormField label="API Key" required hint="Used to authenticate this client's agent">
          <FormInput value={form.api_key} onChange={set("api_key")} type="password" placeholder="••••••••" />
        </FormField>
      )}
      <FormField label="Connection Type">
        <FormSelect value={form.connection_type} onChange={set("connection_type")} options={CONNECTION_TYPES} placeholder="None" />
      </FormField>
      {form.connection_type === "openvas" && (
        <div className="form-grid form-grid--2">
          <FormField label="OpenVAS URL"><FormInput value={form.openvas_url} onChange={set("openvas_url")} placeholder="https://openvas:9390" /></FormField>
          <FormField label="Username"><FormInput value={form.openvas_username} onChange={set("openvas_username")} placeholder="admin" /></FormField>
          <div className="form-grid__full">
            <FormField label="Password"><FormInput value={form.openvas_password} onChange={set("openvas_password")} type="password" /></FormField>
          </div>
        </div>
      )}
      {form.connection_type === "secureworks" && (
        <div className="form-grid form-grid--2">
          <FormField label="Secureworks URL"><FormInput value={form.secureworks_url} onChange={set("secureworks_url")} /></FormField>
          <FormField label="Client ID"><FormInput value={form.secureworks_client_id} onChange={set("secureworks_client_id")} /></FormField>
          <div className="form-grid__full">
            <FormField label="Client Secret"><FormInput value={form.secureworks_client_secret} onChange={set("secureworks_client_secret")} type="password" /></FormField>
          </div>
        </div>
      )}
      <div className="modal-footer">
        <button type="button" className="portal-button portal-button--secondary" onClick={onCancel}>Cancel</button>
        <button type="submit" className="portal-button portal-button--primary" disabled={submitting}>
          {submitting ? "Saving…" : initial ? "Save changes" : "Create client"}
        </button>
      </div>
    </form>
  );
}

function AdminClientsView() {
  const toast = useToast();
  const [data, setData] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [showCreate, setShowCreate] = useState(false);
  const [editTarget, setEditTarget] = useState(null);
  const [deleteTarget, setDeleteTarget] = useState(null);
  const [usersTarget, setUsersTarget] = useState(null);
  const [users, setUsers] = useState([]);
  const [submitting, setSubmitting] = useState(false);
  const [showAddUser, setShowAddUser] = useState(false);
  const [userForm, setUserForm] = useState({ email: "", password: "" });

  const load = useCallback(() => {
    setLoading(true);
    clients.list().then((r) => { setData(r.data); setError(""); }).catch((e) => setError(e.response?.data?.detail || "Failed to load")).finally(() => setLoading(false));
  }, []);

  useEffect(() => { load(); }, [load]);

  const openUsers = (client) => {
    setUsersTarget(client);
    clients.users(client.id).then((r) => setUsers(r.data)).catch(() => setUsers([]));
  };

  const handleCreate = async (form) => {
    setSubmitting(true);
    try {
      await clients.create(form);
      toast("Client created", "success");
      setShowCreate(false);
      load();
    } catch (e) { toast(e.response?.data?.detail || "Failed to create", "error"); }
    finally { setSubmitting(false); }
  };

  const handleUpdate = async (form) => {
    setSubmitting(true);
    try {
      await clients.update(editTarget.id, form);
      toast("Client updated", "success");
      setEditTarget(null);
      load();
    } catch (e) { toast(e.response?.data?.detail || "Failed to update", "error"); }
    finally { setSubmitting(false); }
  };

  const handleDelete = async () => {
    try {
      await clients.delete(deleteTarget.id);
      toast("Client deleted", "success");
      setDeleteTarget(null);
      load();
    } catch (e) { toast(e.response?.data?.detail || "Failed to delete", "error"); }
  };

  const handleAddUser = async (e) => {
    e.preventDefault();
    try {
      await clients.createUser(usersTarget.id, userForm);
      toast("User created", "success");
      setShowAddUser(false);
      setUserForm({ email: "", password: "" });
      clients.users(usersTarget.id).then((r) => setUsers(r.data));
    } catch (err) { toast(err.response?.data?.detail || "Failed", "error"); }
  };

  const filtered = data.filter((c) => c.name.toLowerCase().includes(search.toLowerCase()));

  return (
    <div className="portal-page-grid">
      <PortalPageHeader eyebrow="Admin" title="Clients" subtitle="Manage tenant organizations and their users." />
      <Panel
        title={`${data.length} client${data.length !== 1 ? "s" : ""}`}
        actions={
          <div className="panel-actions-row">
            <SearchBar value={search} onChange={setSearch} placeholder="Search clients…" />
            <button className="portal-button portal-button--primary" onClick={() => setShowCreate(true)}>+ Add client</button>
          </div>
        }
      >
        {loading ? <LoadingState /> : error ? <ErrorState label="Could not load clients." detail={error} onRetry={load} /> :
          filtered.length === 0 ? <EmptyState label="No clients found." /> : (
            <DataTable rowKey="id" rows={filtered} columns={[
              { key: "name", label: "Name" },
              { key: "vpn_ip", label: "VPN IP" },
              { key: "connection_type", label: "Connection", render: (v) => v ? tc(v) : "—" },
              { key: "is_active", label: "Status", render: (v) => <StatusPill tone={v ? "success" : "critical"}>{v ? "Active" : "Inactive"}</StatusPill> },
              { key: "created_at", label: "Created", render: fd },
              {
                key: "_actions", label: "", render: (_, row) => (
                  <ActionMenu actions={[
                    { label: "Edit", onClick: () => setEditTarget(row) },
                    { label: "Manage users", onClick: () => openUsers(row) },
                    { label: "Test connection", onClick: () => clients.testConnection(row.id).then(() => toast("Connection OK", "success")).catch(() => toast("Connection failed", "error")) },
                    "divider",
                    { label: "Delete", danger: true, onClick: () => setDeleteTarget(row) },
                  ]} />
                )
              },
            ]} />
          )}
      </Panel>

      {showCreate && (
        <Modal title="Add Client" size="lg" onClose={() => setShowCreate(false)}>
          <ClientForm onSubmit={handleCreate} onCancel={() => setShowCreate(false)} submitting={submitting} />
        </Modal>
      )}
      {editTarget && (
        <Modal title="Edit Client" size="lg" onClose={() => setEditTarget(null)}>
          <ClientForm initial={editTarget} onSubmit={handleUpdate} onCancel={() => setEditTarget(null)} submitting={submitting} />
        </Modal>
      )}
      {deleteTarget && (
        <ConfirmDialog
          title="Delete client"
          message={`Delete "${deleteTarget.name}"? This cannot be undone.`}
          danger
          onConfirm={handleDelete}
          onCancel={() => setDeleteTarget(null)}
        />
      )}
      {usersTarget && (
        <Drawer title={`Users — ${usersTarget.name}`} onClose={() => { setUsersTarget(null); setShowAddUser(false); }}>
          <div className="drawer-section">
            <div className="drawer-section-header">
              <span>{users.length} user{users.length !== 1 ? "s" : ""}</span>
              <button className="portal-button portal-button--secondary portal-button--sm" onClick={() => setShowAddUser((p) => !p)}>
                {showAddUser ? "Cancel" : "+ Add user"}
              </button>
            </div>
            {showAddUser && (
              <form className="inline-form" onSubmit={handleAddUser}>
                <FormInput value={userForm.email} onChange={(v) => setUserForm((p) => ({ ...p, email: v }))} placeholder="user@example.com" type="email" />
                <FormInput value={userForm.password} onChange={(v) => setUserForm((p) => ({ ...p, password: v }))} placeholder="Password" type="password" />
                <button type="submit" className="portal-button portal-button--primary portal-button--sm">Create</button>
              </form>
            )}
            {users.map((u) => (
              <div key={u.id} className="detail-row">
                <span className="detail-label">{u.email}</span>
                <StatusPill tone={u.is_active ? "success" : "neutral"}>{u.is_active ? "Active" : "Inactive"}</StatusPill>
              </div>
            ))}
            {users.length === 0 && <EmptyState label="No users yet." />}
          </div>
        </Drawer>
      )}
    </div>
  );
}

// ─── Sources ──────────────────────────────────────────────────────────────────
const SOURCE_TYPES = [
  { value: "rss", label: "RSS" }, { value: "misp_feed", label: "MISP Feed" },
  { value: "otx", label: "AlienVault OTX" }, { value: "abuse_ch", label: "Abuse.ch" },
  { value: "circl", label: "CIRCL" }, { value: "secureworks", label: "Secureworks" },
  { value: "manual", label: "Manual" },
];

function SourceForm({ initial, onSubmit, onCancel, clientList, submitting }) {
  const [form, setForm] = useState({
    name: initial?.name || "", type: initial?.type || "rss",
    url: initial?.url || "", polling_interval_minutes: initial?.polling_interval_minutes || 60,
    is_active: initial?.is_active !== false, client_id: initial?.client_id || "", api_key: "",
  });
  const set = (k) => (v) => setForm((p) => ({ ...p, [k]: v }));

  return (
    <form onSubmit={(e) => { e.preventDefault(); onSubmit(form); }}>
      <div className="form-grid form-grid--2">
        <FormField label="Name" required><FormInput value={form.name} onChange={set("name")} placeholder="My Source" /></FormField>
        <FormField label="Type" required>
          <FormSelect value={form.type} onChange={set("type")} options={SOURCE_TYPES} />
        </FormField>
      </div>
      <FormField label="URL" hint="Feed URL or API endpoint">
        <FormInput value={form.url} onChange={set("url")} placeholder="https://…" />
      </FormField>
      <div className="form-grid form-grid--2">
        <FormField label="Poll interval (minutes)">
          <FormInput value={form.polling_interval_minutes} onChange={(v) => set("polling_interval_minutes")(parseInt(v) || 60)} type="number" />
        </FormField>
        <FormField label="Scoped to client">
          <FormSelect value={form.client_id} onChange={set("client_id")}
            options={clientList.map((c) => ({ value: c.id, label: c.name }))} placeholder="Global (all clients)" />
        </FormField>
      </div>
      <FormField label="API Key" hint="Leave blank to keep existing key">
        <FormInput value={form.api_key} onChange={set("api_key")} type="password" placeholder="••••••••" />
      </FormField>
      <div className="modal-footer">
        <button type="button" className="portal-button portal-button--secondary" onClick={onCancel}>Cancel</button>
        <button type="submit" className="portal-button portal-button--primary" disabled={submitting}>
          {submitting ? "Saving…" : initial ? "Save changes" : "Add source"}
        </button>
      </div>
    </form>
  );
}

function AdminSourcesView() {
  const toast = useToast();
  const [data, setData] = useState([]);
  const [clientList, setClientList] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [showCreate, setShowCreate] = useState(false);
  const [editTarget, setEditTarget] = useState(null);
  const [deleteTarget, setDeleteTarget] = useState(null);
  const [detail, setDetail] = useState(null);
  const [submitting, setSubmitting] = useState(false);

  const load = useCallback(() => {
    setLoading(true);
    Promise.all([sources.list(), clients.list()]).then(([s, c]) => {
      setData(s.data); setClientList(c.data); setError("");
    }).catch((e) => setError(e.response?.data?.detail || "Failed")).finally(() => setLoading(false));
  }, []);

  useEffect(() => { load(); }, [load]);

  const handleCreate = async (form) => {
    setSubmitting(true);
    try { await sources.create(form); toast("Source added", "success"); setShowCreate(false); load(); }
    catch (e) { toast(e.response?.data?.detail || "Failed", "error"); }
    finally { setSubmitting(false); }
  };

  const handleUpdate = async (form) => {
    setSubmitting(true);
    try { await sources.update(editTarget.id, form); toast("Source updated", "success"); setEditTarget(null); load(); }
    catch (e) { toast(e.response?.data?.detail || "Failed", "error"); }
    finally { setSubmitting(false); }
  };

  const handleToggle = async (src) => {
    try { await sources.update(src.id, { is_active: !src.is_active }); toast(src.is_active ? "Source disabled" : "Source enabled", "success"); load(); }
    catch (e) { toast(e.response?.data?.detail || "Failed", "error"); }
  };

  const handleDelete = async () => {
    try { await sources.delete(deleteTarget.id); toast("Source deleted", "success"); setDeleteTarget(null); load(); }
    catch (e) { toast(e.response?.data?.detail || "Failed", "error"); }
  };

  const clientName = (id) => clientList.find((c) => c.id === id)?.name || "—";
  const filtered = data.filter((s) => s.name.toLowerCase().includes(search.toLowerCase()));

  return (
    <div className="portal-page-grid">
      <PortalPageHeader eyebrow="Admin" title="Sources" subtitle="Threat intelligence feeds and collectors." />
      <Panel
        title={`${data.length} source${data.length !== 1 ? "s" : ""}`}
        actions={
          <div className="panel-actions-row">
            <SearchBar value={search} onChange={setSearch} placeholder="Search sources…" />
            <button className="portal-button portal-button--primary" onClick={() => setShowCreate(true)}>+ Add source</button>
          </div>
        }
      >
        {loading ? <LoadingState /> : error ? <ErrorState label="Could not load sources." detail={error} onRetry={load} /> :
          filtered.length === 0 ? <EmptyState label="No sources found." /> : (
            <DataTable rowKey="id" rows={filtered} columns={[
              { key: "name", label: "Name" },
              { key: "type", label: "Type", render: (v) => tc(v) },
              { key: "client_id", label: "Scope", render: (v) => v ? clientName(v) : "Global" },
              { key: "polling_interval_minutes", label: "Poll (min)" },
              { key: "is_active", label: "Status", render: (_, r) => (
                <StatusPill tone={!r.is_active ? "critical" : r.consecutive_failures ? "warning" : "success"}>
                  {!r.is_active ? "Disabled" : r.consecutive_failures ? `${r.consecutive_failures} fails` : "Healthy"}
                </StatusPill>
              )},
              { key: "last_polled_at", label: "Last Poll", render: fdt },
              { key: "_actions", label: "", render: (_, row) => (
                <ActionMenu actions={[
                  { label: "View details", onClick: () => setDetail(row) },
                  { label: "Edit", onClick: () => setEditTarget(row) },
                  { label: row.is_active ? "Disable" : "Enable", onClick: () => handleToggle(row) },
                  "divider",
                  { label: "Delete", danger: true, onClick: () => setDeleteTarget(row) },
                ]} />
              )},
            ]} />
          )}
      </Panel>

      {showCreate && (
        <Modal title="Add Source" size="lg" onClose={() => setShowCreate(false)}>
          <SourceForm clientList={clientList} onSubmit={handleCreate} onCancel={() => setShowCreate(false)} submitting={submitting} />
        </Modal>
      )}
      {editTarget && (
        <Modal title="Edit Source" size="lg" onClose={() => setEditTarget(null)}>
          <SourceForm initial={editTarget} clientList={clientList} onSubmit={handleUpdate} onCancel={() => setEditTarget(null)} submitting={submitting} />
        </Modal>
      )}
      {deleteTarget && (
        <ConfirmDialog title="Delete source" message={`Delete "${deleteTarget.name}"?`} danger onConfirm={handleDelete} onCancel={() => setDeleteTarget(null)} />
      )}
      {detail && (
        <Drawer title={detail.name} onClose={() => setDetail(null)}>
          <div className="detail-section">
            <DetailRow label="Type" value={tc(detail.type)} />
            <DetailRow label="URL" value={detail.url} mono />
            {detail.api_key_vault_path && (
              <DetailRow label="API key" value={<StatusPill tone="success">Stored in Vault</StatusPill>} />
            )}
            <DetailRow label="Poll interval" value={`${detail.polling_interval_minutes} min`} />
            <DetailRow label="Status" value={detail.is_active ? "Active" : "Disabled"} />
            <DetailRow label="Consecutive failures" value={detail.consecutive_failures} />
            <DetailRow label="Last error" value={detail.last_error_message} />
            <DetailRow label="Last polled" value={fdt(detail.last_polled_at)} />
            <DetailRow label="Created" value={fdt(detail.created_at)} />
          </div>
        </Drawer>
      )}
    </div>
  );
}

// ─── Collections ──────────────────────────────────────────────────────────────
function AdminCollectionsView() {
  const toast = useToast();
  const [data, setData] = useState([]);
  const [sourceList, setSourceList] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [statusFilter, setStatusFilter] = useState(null);
  const [detail, setDetail] = useState(null);
  const [showTrigger, setShowTrigger] = useState(false);
  const [triggerForm, setTriggerForm] = useState({ source_id: "", seed_text: "" });
  const [submitting, setSubmitting] = useState(false);

  const load = useCallback(() => {
    setLoading(true);
    Promise.all([collections.list(), sources.list()]).then(([c, s]) => {
      setData(c.data); setSourceList(s.data); setError("");
    }).catch((e) => setError(e.response?.data?.detail || "Failed")).finally(() => setLoading(false));
  }, []);

  useEffect(() => { load(); }, [load]);

  const handleTrigger = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      await collections.create({ source_id: triggerForm.source_id || undefined, seed_text: triggerForm.seed_text || undefined });
      toast("Collection job queued", "success");
      setShowTrigger(false);
      load();
    } catch (err) { toast(err.response?.data?.detail || "Failed", "error"); }
    finally { setSubmitting(false); }
  };

  const STATUS_OPTIONS = [
    { value: "pending", label: "Pending" }, { value: "running", label: "Running" },
    { value: "success", label: "Success" }, { value: "failed", label: "Failed" },
  ];

  const filtered = data.filter((c) => !statusFilter || c.status === statusFilter);

  return (
    <div className="portal-page-grid">
      <PortalPageHeader eyebrow="Admin" title="Collections" subtitle="Feed ingestion job history." />
      <Panel
        title={`${filtered.length} run${filtered.length !== 1 ? "s" : ""}`}
        actions={
          <div className="panel-actions-row">
            <FilterSelect value={statusFilter} onChange={setStatusFilter} options={STATUS_OPTIONS} placeholder="All statuses" />
            <button className="portal-button portal-button--primary" onClick={() => setShowTrigger(true)}>+ Trigger collection</button>
            <button className="portal-button portal-button--secondary" onClick={load}>Refresh</button>
          </div>
        }
      >
        {loading ? <LoadingState /> : error ? <ErrorState label="Could not load." detail={error} onRetry={load} /> :
          filtered.length === 0 ? <EmptyState label="No collection jobs." /> : (
            <DataTable rowKey="id" rows={filtered} onRowClick={setDetail} columns={[
              { key: "id", label: "Run ID", render: (v) => <code>{String(v).slice(0, 8)}</code> },
              { key: "source_id", label: "Source", render: (v) => v ? <code>{String(v).slice(0, 8)}</code> : "All sources" },
              { key: "status", label: "Status", render: (v) => <StatusPill tone={statusTone(v)}>{tc(v)}</StatusPill> },
              { key: "started_at", label: "Started", render: fdt },
              { key: "finished_at", label: "Finished", render: fdt },
              { key: "error_message", label: "Error", render: (v) => v ? <span className="error-text">{v.slice(0, 60)}{v.length > 60 ? "…" : ""}</span> : "—" },
            ]} />
          )}
      </Panel>

      {showTrigger && (
        <Modal title="Trigger Collection" onClose={() => setShowTrigger(false)}>
          <form onSubmit={handleTrigger}>
            <FormField label="Source" hint="Leave blank to run all active sources">
              <FormSelect value={triggerForm.source_id} onChange={(v) => setTriggerForm((p) => ({ ...p, source_id: v }))}
                options={sourceList.filter((s) => s.is_active).map((s) => ({ value: s.id, label: s.name }))}
                placeholder="All active sources" />
            </FormField>
            <FormField label="Seed text (optional)" hint="Manual intelligence text to inject">
              <FormTextarea value={triggerForm.seed_text} onChange={(v) => setTriggerForm((p) => ({ ...p, seed_text: v }))} placeholder="Paste threat report or IOC list…" />
            </FormField>
            <div className="modal-footer">
              <button type="button" className="portal-button portal-button--secondary" onClick={() => setShowTrigger(false)}>Cancel</button>
              <button type="submit" className="portal-button portal-button--primary" disabled={submitting}>{submitting ? "Queuing…" : "Trigger"}</button>
            </div>
          </form>
        </Modal>
      )}

      {detail && (
        <Drawer title={`Collection — ${String(detail.id).slice(0, 8)}`} onClose={() => setDetail(null)}>
          <div className="detail-section">
            <DetailRow label="Status" value={<StatusPill tone={statusTone(detail.status)}>{tc(detail.status)}</StatusPill>} />
            <DetailRow label="Source" value={detail.source_id || "All sources"} mono />
            <DetailRow label="Started" value={fdt(detail.started_at)} />
            <DetailRow label="Finished" value={fdt(detail.finished_at)} />
            <DetailRow label="Duration" value={fdur(detail.started_at, detail.finished_at)} />
            {detail.error_message && (
              <div className="detail-error-box">{detail.error_message}</div>
            )}
            {detail.result_summary && (
              <div className="detail-json">
                <div className="detail-json__label">Result summary</div>
                <pre>{JSON.stringify(detail.result_summary, null, 2)}</pre>
              </div>
            )}
          </div>
        </Drawer>
      )}
    </div>
  );
}

// ─── Hunting Jobs ─────────────────────────────────────────────────────────────
function AdminLaunchCenterView({ navTo }) {
  const toast = useToast();
  const [clientList, setClientList] = useState([]);
  const [sourceList, setSourceList] = useState([]);
  const [jobList, setJobList] = useState([]);
  const [alertList, setAlertList] = useState([]);
  const [reportList, setReportList] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [lastLaunch, setLastLaunch] = useState(null);
  const [form, setForm] = useState({
    type: "full_hunt",
    client_id: "",
    source_id: "",
    categories: ["ransomware", "credential"],
    theme: "",
    period_days: "7",
    seed_text: "",
  });

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [clientRes, sourceRes, jobRes, alertRes, reportRes] = await Promise.all([
        clients.list(),
        sources.list(),
        hunting.list(),
        alerts.list({ status: "open" }),
        reports.list(),
      ]);
      setClientList(clientRes.data);
      setSourceList(sourceRes.data);
      setJobList(jobRes.data);
      setAlertList(alertRes.data);
      setReportList(reportRes.data);
      setError("");
    } catch (e) {
      setError(e.response?.data?.detail || "Failed to load launch data.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  const activeClients = useMemo(() => clientList.filter((client) => client.is_active !== false), [clientList]);
  const activeSources = useMemo(() => sourceList.filter((source) => source.is_active !== false), [sourceList]);
  const healthySources = useMemo(
    () => activeSources.filter((source) => !source.consecutive_failures).length,
    [activeSources]
  );
  const runningJobs = useMemo(
    () => sortNewest(jobList.filter((job) => ["pending", "running"].includes(job.status))),
    [jobList]
  );
  const recentJobs = useMemo(() => sortNewest(jobList).slice(0, 5), [jobList]);
  const readyReports = useMemo(() => reportList.filter((report) => report.status === "ready"), [reportList]);
  const themeFromCategories = useMemo(() => buildThemeFromCategories(form.categories), [form.categories]);
  const effectiveTheme = form.theme.trim() || themeFromCategories;

  const clientName = (clientId) => activeClients.find((client) => client.id === clientId)?.name || "Selected client";
  const sourceLabel = !form.source_id
    ? `${activeSources.length} active source${activeSources.length === 1 ? "" : "s"}`
    : activeSources.find((source) => source.id === form.source_id)?.name || "Selected source";

  const estimate = useMemo(() => {
    const sourceFactor = !form.source_id ? Math.max(activeSources.length, 1) : 1;
    const categoryFactor = Math.max(form.categories.length, 1);
    const days = Math.max(parseInt(form.period_days || "7", 10) || 7, 1);

    if (form.type === "collection") {
      const low = sourceFactor * 10 + categoryFactor * 4;
      return { iocs: `${low}-${low + 60}`, correlation: "Deferred", report: "No", duration: `${Math.max(2, Math.ceil(days / 4))}-${Math.max(4, Math.ceil(days / 2))} min` };
    }
    if (form.type === "nlp") {
      return { iocs: `${categoryFactor * 4}-${categoryFactor * 10}`, correlation: "No", report: "No", duration: "1-3 min" };
    }
    if (form.type === "correlation") {
      return { iocs: `${categoryFactor * 6}-${categoryFactor * 14}`, correlation: "Yes", report: "Optional", duration: "2-5 min" };
    }
    if (form.type === "report_gen") {
      return { iocs: "Existing findings", correlation: "Reuse latest hunt", report: "PDF generated", duration: "1-2 min" };
    }

    const low = sourceFactor * 6 + categoryFactor * 3;
    return { iocs: `${low}-${low + 24}`, correlation: "Yes", report: "PDF generated", duration: `${Math.max(4, Math.ceil(days / 3))}-${Math.max(8, Math.ceil(days / 2))} min` };
  }, [activeSources.length, form.categories.length, form.period_days, form.source_id, form.type]);

  const pipeline = useMemo(() => {
    const hasClient = Boolean(form.client_id);
    const hasSources = activeSources.length > 0;
    return PIPELINE_STAGES.map((stage) => {
      const enabled = stage.enabledBy.includes(form.type);
      let ready = false;
      if (enabled && stage.key === "collection") ready = hasClient && hasSources;
      if (enabled && stage.key === "nlp") ready = hasClient && Boolean(effectiveTheme || form.seed_text);
      if (enabled && stage.key === "correlation") ready = hasClient && (hasSources || Boolean(form.seed_text));
      if (enabled && stage.key === "alerts") ready = hasClient && hasSources;
      if (enabled && stage.key === "report") ready = hasClient;
      return { ...stage, enabled, ready };
    });
  }, [activeSources.length, effectiveTheme, form.client_id, form.seed_text, form.type]);

  const resourceBars = useMemo(() => ([
    { label: "Active Clients", value: pct(activeClients.length, clientList.length || 1), detail: `${activeClients.length}/${clientList.length || 0} live`, tone: "var(--teal)" },
    { label: "Source Health", value: pct(healthySources, activeSources.length || 1), detail: `${healthySources}/${activeSources.length || 0} healthy`, tone: "var(--amber)" },
    { label: "Job Pressure", value: Math.min(runningJobs.length * 24, 100), detail: `${runningJobs.length} pending/running`, tone: "var(--blue)" },
    { label: "Reports Ready", value: pct(readyReports.length, reportList.length || 1), detail: `${readyReports.length}/${reportList.length || 0} ready`, tone: "var(--green)" },
  ]), [activeClients.length, activeSources.length, clientList.length, healthySources, readyReports.length, reportList.length, runningJobs.length]);

  const applyCategories = (categories) => {
    setForm((current) => {
      const nextTheme = buildThemeFromCategories(categories);
      const shouldSyncTheme = !current.theme || current.theme === buildThemeFromCategories(current.categories);
      return { ...current, categories, theme: shouldSyncTheme ? nextTheme : current.theme };
    });
  };

  const toggleCategory = (categoryId) => {
    applyCategories(
      form.categories.includes(categoryId)
        ? form.categories.filter((id) => id !== categoryId)
        : [...form.categories, categoryId]
    );
  };

  const handlePreset = (preset) => {
    setForm((current) => ({
      ...current,
      type: preset.type,
      categories: preset.categories,
      theme: buildThemeFromCategories(preset.categories),
      seed_text: preset.seedText,
      period_days: String(preset.periodDays || current.period_days),
    }));
  };

  const handleLaunch = async () => {
    if (!form.client_id) {
      toast("Select a client before launching.", "error");
      return;
    }

    setSubmitting(true);
    try {
      const response = await hunting.create({
        type: form.type,
        client_id: form.client_id,
        source_id: form.source_id || undefined,
        theme: effectiveTheme || undefined,
        period_days: form.period_days ? parseInt(form.period_days, 10) : undefined,
        seed_text: form.seed_text || undefined,
      });
      setLastLaunch(response.data);
      toast("Hunt launched", "success");
      await load();
    } catch (e) {
      toast(e.response?.data?.detail || "Failed to launch hunt", "error");
    } finally {
      setSubmitting(false);
    }
  };

  if (loading) return <LoadingState label="Loading launch center..." />;
  if (error) return <ErrorState label="Could not load launch center." detail={error} onRetry={load} />;

  return (
    <div className="portal-page-grid">
      <PortalPageHeader
        eyebrow="SOC Admin"
        title="Launch Center"
        subtitle="Operational job launchpad for the real hunting pipeline."
        actions={
          <button className="portal-button portal-button--secondary" onClick={() => navTo("jobs")}>
            View Running Jobs
          </button>
        }
      />

      <div className="launch-layout">
        <div className="launch-main">
          <Panel title="Hunt Presets" subtitle="One-click templates mapped to live project workflows.">
            <div className="presets-grid">
              {LAUNCH_PRESETS.map((preset) => (
                <button key={preset.id} className="preset-btn" type="button" onClick={() => handlePreset(preset)}>
                  <Icon name={preset.icon} size={14} color={preset.accent} />
                  <span>{preset.label}</span>
                </button>
              ))}
            </div>
          </Panel>

          <Panel title="Operation Type" subtitle="Only real job types exposed by the backend are listed here.">
            <div className="op-type-grid">
              {OPERATION_TYPES.map((operation) => (
                <button
                  key={operation.id}
                  type="button"
                  className={`op-type-card${form.type === operation.id ? " is-selected" : ""}`}
                  onClick={() => setForm((current) => ({ ...current, type: operation.id }))}
                >
                  <div className="op-type-card__icon">
                    <Icon name={operation.icon} size={18} color={operation.accent} />
                  </div>
                  <div className="op-type-card__title">{operation.label}</div>
                  <div className="op-type-card__desc">{operation.description}</div>
                </button>
              ))}
            </div>
          </Panel>

          <Panel title="Configure Job" subtitle="Client scope, categories, theme, and execution window.">
            <div className="launch-form-grid">
              <FormField label="Client" required>
                <FormSelect
                  value={form.client_id}
                  onChange={(value) => setForm((current) => ({ ...current, client_id: value }))}
                  options={activeClients.map((client) => ({ value: client.id, label: client.name }))}
                  placeholder="Select client"
                />
              </FormField>
              <FormField label="Source">
                <FormSelect
                  value={form.source_id}
                  onChange={(value) => setForm((current) => ({ ...current, source_id: value }))}
                  options={activeSources.map((source) => ({ value: source.id, label: `${source.name} (${tc(source.type)})` }))}
                  placeholder="All active sources"
                />
              </FormField>

              <div className="launch-form-grid__full">
                <div className="launch-chip-header">
                  <div>
                    <div className="form-label">Hunt Categories</div>
                    <div className="launch-chip-copy">Categories seed the theme below using the live project taxonomy.</div>
                  </div>
                  <button type="button" className="launch-link-btn" onClick={() => applyCategories(HUNT_CATEGORY_OPTIONS.map((category) => category.id))}>
                    Select All
                  </button>
                </div>
                <div className="launch-chip-grid">
                  {HUNT_CATEGORY_OPTIONS.map((category) => (
                    <button
                      key={category.id}
                      type="button"
                      className={`launch-chip${form.categories.includes(category.id) ? " is-selected" : ""}`}
                      onClick={() => toggleCategory(category.id)}
                    >
                      {category.label}
                    </button>
                  ))}
                </div>
              </div>

              <FormField label="Hunt Theme / Seed">
                <FormInput
                  value={form.theme}
                  onChange={(value) => setForm((current) => ({ ...current, theme: value }))}
                  placeholder={themeFromCategories || "ransomware, phishing, beaconing"}
                />
              </FormField>
              <FormField label="Period (days)">
                <FormInput
                  value={form.period_days}
                  onChange={(value) => setForm((current) => ({ ...current, period_days: value }))}
                  type="number"
                  placeholder="7"
                />
              </FormField>

              <div className="launch-form-grid__full">
                <FormField label="Seed Text" hint="Paste advisory text, raw IoCs, or client-specific context for the pipeline.">
                  <FormTextarea
                    value={form.seed_text}
                    onChange={(value) => setForm((current) => ({ ...current, seed_text: value }))}
                    rows={5}
                    placeholder="Paste intelligence content, reported TTPs, or client telemetry notes here."
                  />
                </FormField>
              </div>
            </div>

            <div className="launch-estimate">
              <div className="launch-estimate__title">Estimated Output</div>
              <div className="launch-estimate__grid">
                <div className="launch-estimate__card">
                  <span>Likely IoCs</span>
                  <strong>{estimate.iocs}</strong>
                </div>
                <div className="launch-estimate__card">
                  <span>Correlation</span>
                  <strong>{estimate.correlation}</strong>
                </div>
                <div className="launch-estimate__card">
                  <span>Report</span>
                  <strong>{estimate.report}</strong>
                </div>
                <div className="launch-estimate__card">
                  <span>Duration</span>
                  <strong>{estimate.duration}</strong>
                </div>
              </div>
            </div>

            <div className="launch-actions">
              <button className="portal-button portal-button--secondary" type="button" onClick={() => handlePreset(LAUNCH_PRESETS[0])}>
                Reset to Hunt Baseline
              </button>
              <button className="portal-button portal-button--primary" type="button" onClick={handleLaunch} disabled={submitting}>
                {submitting ? "Launching..." : "Launch Job"}
              </button>
            </div>

            {lastLaunch ? (
              <div className="launch-status-card">
                <div>
                  <div className="launch-status-card__title">Latest launch accepted</div>
                  <div className="launch-status-card__copy">
                    {tc(lastLaunch.type)} queued for {clientName(lastLaunch.client_id)} as job <code>{String(lastLaunch.id).slice(0, 8)}</code>.
                  </div>
                </div>
                <div className="launch-status-card__actions">
                  <button className="portal-button portal-button--secondary portal-button--sm" type="button" onClick={() => navTo("jobs")}>
                    Open Jobs
                  </button>
                  <button className="portal-button portal-button--secondary portal-button--sm" type="button" onClick={() => navTo("iocs")}>
                    IoC Center
                  </button>
                  <button className="portal-button portal-button--secondary portal-button--sm" type="button" onClick={() => navTo("reports")}>
                    Reports
                  </button>
                </div>
              </div>
            ) : null}
          </Panel>
        </div>

        <div className="launch-side">
          <Panel title="Pipeline Preview" subtitle="Stage readiness updates as the config changes.">
            <div className="pipeline-steps">
              {PIPELINE_STAGES.map((stage, index) => {
                const preview = pipeline[index];
                return (
                  <div key={stage.key} className={`pipeline-step${preview.ready ? " is-active" : ""}`}>
                    <div className="pipeline-step__num">{index + 1}</div>
                    <div style={{ flex: 1 }}>
                      <div className="pipeline-step__label">{stage.label}</div>
                      <div className="pipeline-step__sub">
                        {stage.key === "collection" ? `${sourceLabel} · ${form.period_days || 7}d window` : stage.description}
                      </div>
                    </div>
                    <div className="pipeline-step__badge">
                      {!preview.enabled ? "Skip" : preview.ready ? "Ready" : "Waiting"}
                    </div>
                  </div>
                );
              })}
            </div>
          </Panel>

          <Panel title="Running & Recent Jobs" subtitle="Live queue and latest completed work.">
            {recentJobs.length === 0 ? (
              <EmptyState label="No jobs have been launched yet." />
            ) : (
              <div className="launch-schedule">
                {recentJobs.map((job) => (
                  <div key={job.id} className="launch-schedule__item">
                    <div>
                      <div className="launch-schedule__title">{tc(job.type)} — {clientName(job.client_id)}</div>
                      <div className="launch-schedule__meta">{fdt(job.created_at)}</div>
                    </div>
                    <StatusPill tone={statusTone(job.status)}>{tc(job.status)}</StatusPill>
                  </div>
                ))}
              </div>
            )}
          </Panel>

          <Panel title="Resource Usage" subtitle="Real operational ratios derived from live platform data.">
            <div className="launch-resource-list">
              {resourceBars.map((item) => (
                <div key={item.label} className="launch-resource-row">
                  <div className="launch-resource-row__label">
                    <span>{item.label}</span>
                    <span>{item.detail}</span>
                  </div>
                  <div className="launch-resource-row__track">
                    <div className="launch-resource-row__fill" style={{ width: `${item.value}%`, background: item.tone }} />
                  </div>
                </div>
              ))}
            </div>
          </Panel>

          <Panel title="Current Configuration" subtitle="What will be sent to the backend when you launch.">
            <div className="launch-summary">
              <DetailRow label="Client" value={form.client_id ? clientName(form.client_id) : "Not selected"} />
              <DetailRow label="Source scope" value={sourceLabel} />
              <DetailRow label="Job type" value={tc(form.type)} />
              <DetailRow label="Theme" value={effectiveTheme || "Manual seed only"} />
              <DetailRow label="Open alerts" value={alertList.length} />
              <DetailRow label="Ready reports" value={readyReports.length} />
            </div>
          </Panel>
        </div>
      </div>
    </div>
  );
}

function HuntingJobForm({ clientList, sourceList, onSubmit, onCancel, submitting }) {
  const [form, setForm] = useState({
    type: "full_hunt", client_id: "", source_id: "", theme: "", period_days: "", seed_text: "",
  });
  const set = (k) => (v) => setForm((p) => ({ ...p, [k]: v }));

  const JOB_TYPES = [
    { value: "full_hunt", label: "Full Hunt (end-to-end)" },
    { value: "collection", label: "Collection only" },
  ];

  return (
    <form onSubmit={(e) => { e.preventDefault(); onSubmit(form); }}>
      <div className="form-grid form-grid--2">
        <FormField label="Job type" required>
          <FormSelect value={form.type} onChange={set("type")} options={JOB_TYPES} />
        </FormField>
        <FormField label="Client scope">
          <FormSelect value={form.client_id} onChange={set("client_id")}
            options={clientList.map((c) => ({ value: c.id, label: c.name }))} placeholder="No specific client" />
        </FormField>
        <FormField label="Source">
          <FormSelect value={form.source_id} onChange={set("source_id")}
            options={sourceList.filter((s) => s.is_active).map((s) => ({ value: s.id, label: `${s.name} (${tc(s.type)})` }))}
            placeholder="All active sources" />
        </FormField>
        <FormField label="Theme / keyword">
          <FormInput value={form.theme} onChange={set("theme")} placeholder="e.g. ransomware, LockBit" />
        </FormField>
        <FormField label="Period (days)">
          <FormInput value={form.period_days} onChange={set("period_days")} type="number" placeholder="7" />
        </FormField>
      </div>
      <FormField label="Seed text" hint="Paste a threat report, news article, or raw IOC list to analyze">
        <FormTextarea value={form.seed_text} onChange={set("seed_text")} rows={6}
          placeholder="Paste intelligence content here — URLs, IPs, CVEs, malware descriptions…" />
      </FormField>
      <div className="modal-footer">
        <button type="button" className="portal-button portal-button--secondary" onClick={onCancel}>Cancel</button>
        <button type="submit" className="portal-button portal-button--primary" disabled={submitting}>
          {submitting ? "Launching…" : "Launch hunt"}
        </button>
      </div>
    </form>
  );
}

function AdminHuntingView({ navTo }) {
  const toast = useToast();
  const [data, setData] = useState([]);
  const [clientList, setClientList] = useState([]);
  const [sourceList, setSourceList] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [statusFilter, setStatusFilter] = useState(null);
  const [typeFilter, setTypeFilter] = useState(null);
  const [page, setPage] = useState(1);
  const [showCreate, setShowCreate] = useState(false);
  const [detail, setDetail] = useState(null);
  const [cancelTarget, setCancelTarget] = useState(null);
  const [submitting, setSubmitting] = useState(false);

  const load = useCallback(() => {
    setLoading(true);
    const params = {};
    if (statusFilter) params.status = statusFilter;
    if (typeFilter) params.type = typeFilter;
    Promise.all([hunting.list(params), clients.list(), sources.list()]).then(([j, c, s]) => {
      setData(j.data); setClientList(c.data); setSourceList(s.data); setError(""); setPage(1);
    }).catch((e) => setError(e.response?.data?.detail || "Failed")).finally(() => setLoading(false));
  }, [statusFilter, typeFilter]);

  useEffect(() => { load(); }, [load]);

  const handleCreate = async (form) => {
    setSubmitting(true);
    try {
      await hunting.create({
        type: form.type,
        client_id: form.client_id || undefined,
        source_id: form.source_id || undefined,
        theme: form.theme || undefined,
        period_days: form.period_days ? parseInt(form.period_days) : undefined,
        seed_text: form.seed_text || undefined,
      });
      toast("Hunt launched", "success");
      setShowCreate(false);
      load();
    } catch (e) { toast(e.response?.data?.detail || "Failed to launch", "error"); }
    finally { setSubmitting(false); }
  };

  const handleCancel = async () => {
    try { await hunting.cancel(cancelTarget.id); toast("Job cancelled", "success"); setCancelTarget(null); load(); }
    catch (e) { toast(e.response?.data?.detail || "Failed", "error"); }
  };

  const clientName = (id) => clientList.find((c) => c.id === id)?.name;
  const paged = data.slice((page - 1) * PER_PAGE, page * PER_PAGE);

  const STATUS_OPTS = [
    { value: "pending", label: "Pending" }, { value: "running", label: "Running" },
    { value: "success", label: "Success" }, { value: "failed", label: "Failed" }, { value: "cancelled", label: "Cancelled" },
  ];
  const TYPE_OPTS = [
    { value: "full_hunt", label: "Full Hunt" }, { value: "collection", label: "Collection" },
    { value: "nlp", label: "NLP" }, { value: "correlation", label: "Correlation" }, { value: "report_gen", label: "Report Gen" },
  ];

  return (
    <div className="portal-page-grid">
      <PortalPageHeader eyebrow="Admin" title="Hunting Jobs"
        subtitle={`${data.length} total jobs — automated threat hunting orchestration.`}
        actions={<button className="portal-button portal-button--primary" onClick={() => (navTo ? navTo("launch") : setShowCreate(true))}>Open Launch Center</button>}
      />
      <Panel
        title={`${data.length} jobs`}
        actions={
          <div className="panel-actions-row">
            <FilterSelect value={statusFilter} onChange={setStatusFilter} options={STATUS_OPTS} placeholder="All statuses" />
            <FilterSelect value={typeFilter} onChange={setTypeFilter} options={TYPE_OPTS} placeholder="All types" />
            <button className="portal-button portal-button--secondary" onClick={() => setShowCreate(true)}>Quick launch</button>
            <button className="portal-button portal-button--secondary" onClick={load}>Refresh</button>
          </div>
        }
      >
        {loading ? <LoadingState /> : error ? <ErrorState label="Could not load jobs." detail={error} onRetry={load} /> :
          paged.length === 0 ? <EmptyState label="No jobs match your filters." /> : (
            <>
              <DataTable rowKey="id" rows={paged} columns={[
                { key: "id", label: "Job ID", render: (v) => <code>{String(v).slice(0, 8)}</code> },
                { key: "type", label: "Type", render: tc },
                { key: "client_id", label: "Client", render: (v) => v ? (clientName(v) || <code>{String(v).slice(0, 8)}</code>) : "—" },
                { key: "status", label: "Status", render: (v) => <StatusPill tone={statusTone(v)}>{tc(v)}</StatusPill> },
                { key: "created_at", label: "Created", render: fdt },
                { key: "finished_at", label: "Duration", render: (_, r) => fdur(r.started_at, r.finished_at) },
                { key: "_actions", label: "", render: (_, row) => (
                  <ActionMenu actions={[
                    { label: "View details", onClick: () => setDetail(row) },
                    { label: "Cancel", onClick: () => setCancelTarget(row), disabled: !["pending", "running"].includes(row.status) },
                  ]} />
                )},
              ]} />
              <Pagination total={data.length} page={page} perPage={PER_PAGE} onChange={setPage} />
            </>
          )}
      </Panel>

      {showCreate && (
        <Modal title="New Hunting Job" subtitle="Configure and launch a threat hunting pipeline." size="lg" onClose={() => setShowCreate(false)}>
          <HuntingJobForm clientList={clientList} sourceList={sourceList} onSubmit={handleCreate} onCancel={() => setShowCreate(false)} submitting={submitting} />
        </Modal>
      )}
      {cancelTarget && (
        <ConfirmDialog title="Cancel job" message={`Cancel job ${String(cancelTarget.id).slice(0, 8)}?`}
          danger onConfirm={handleCancel} onCancel={() => setCancelTarget(null)} />
      )}
      {detail && (
        <Drawer title={`Job — ${String(detail.id).slice(0, 8)}`} onClose={() => setDetail(null)}>
          <div className="detail-section">
            <DetailRow label="ID" value={detail.id} mono />
            <DetailRow label="Type" value={tc(detail.type)} />
            <DetailRow label="Status" value={<StatusPill tone={statusTone(detail.status)}>{tc(detail.status)}</StatusPill>} />
            <DetailRow label="Client" value={clientName(detail.client_id) || detail.client_id} />
            <DetailRow label="Celery task" value={detail.celery_task_id} mono />
            <DetailRow label="Created" value={fdt(detail.created_at)} />
            <DetailRow label="Started" value={fdt(detail.started_at)} />
            <DetailRow label="Finished" value={fdt(detail.finished_at)} />
            <DetailRow label="Duration" value={fdur(detail.started_at, detail.finished_at)} />
            {detail.error_message && <div className="detail-error-box">{detail.error_message}</div>}
            {detail.params && Object.keys(detail.params).length > 0 && (
              <div className="detail-json"><div className="detail-json__label">Parameters</div>
                <pre>{JSON.stringify(detail.params, null, 2)}</pre></div>
            )}
            {detail.result_summary && (
              <div className="detail-json"><div className="detail-json__label">Result summary</div>
                <pre>{JSON.stringify(detail.result_summary, null, 2)}</pre></div>
            )}
          </div>
        </Drawer>
      )}
    </div>
  );
}

// ─── IoC Center ───────────────────────────────────────────────────────────────
function AdminIoCsView() {
  const toast = useToast();
  const [data, setData] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [typeFilter, setTypeFilter] = useState(null);
  const [severityFilter, setSeverityFilter] = useState(null);
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [detail, setDetail] = useState(null);
  const [enriching, setEnriching] = useState(null);

  const load = useCallback((pg = 1) => {
    setLoading(true);
    const params = { limit: PER_PAGE, offset: (pg - 1) * PER_PAGE };
    if (typeFilter) params.type = typeFilter;
    if (severityFilter) params.severity = severityFilter;
    iocs.list(params).then((r) => { setData(r.data); setTotal(r.data.length < PER_PAGE ? (pg - 1) * PER_PAGE + r.data.length : pg * PER_PAGE + 1); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed")).finally(() => setLoading(false));
  }, [typeFilter, severityFilter]);

  useEffect(() => { setPage(1); load(1); }, [load]);

  const handlePageChange = (p) => { setPage(p); load(p); };

  const handleEnrich = async (ioc) => {
    setEnriching(ioc.id);
    try {
      const r = await iocs.enrich(ioc.id);
      toast("IoC enriched", "success");
      if (detail?.id === ioc.id) setDetail((prev) => ({ ...prev, enrichment: r.data.enrichment }));
      load(page);
    } catch (e) { toast(e.response?.data?.detail || "Enrichment failed", "error"); }
    finally { setEnriching(null); }
  };

  const TYPE_OPTS = ["ip","domain","url","md5","sha1","sha256","email","filename","cve","mutex","other"].map((v) => ({ value: v, label: v.toUpperCase() }));
  const SEV_OPTS = ["critical","high","medium","low","info"].map((v) => ({ value: v, label: tc(v) }));

  const filtered = data.filter((i) => !search || i.value.toLowerCase().includes(search.toLowerCase()));

  return (
    <div className="portal-page-grid">
      <PortalPageHeader eyebrow="Admin" title="IoC Center" subtitle="Extracted indicators of compromise." />
      <Panel
        title="Indicators"
        actions={
          <div className="panel-actions-row">
            <SearchBar value={search} onChange={setSearch} placeholder="Filter by value…" />
            <FilterSelect value={typeFilter} onChange={(v) => { setTypeFilter(v); setPage(1); }} options={TYPE_OPTS} placeholder="All types" />
            <FilterSelect value={severityFilter} onChange={(v) => { setSeverityFilter(v); setPage(1); }} options={SEV_OPTS} placeholder="All severities" />
            <button className="portal-button portal-button--secondary" onClick={() => load(page)}>Refresh</button>
          </div>
        }
      >
        {loading ? <LoadingState /> : error ? <ErrorState label="Could not load IoCs." detail={error} onRetry={() => load(page)} /> :
          filtered.length === 0 ? <EmptyState label="No IoCs match your filters." /> : (
            <>
              <DataTable rowKey="id" rows={filtered} onRowClick={setDetail} columns={[
                { key: "value", label: "Indicator", render: (v) => <code className="ioc-value">{v}</code> },
                { key: "type", label: "Type", render: (v) => <span className="type-badge">{v.toUpperCase()}</span> },
                { key: "severity", label: "Severity", render: (v) => <StatusPill tone={severityTone(v)}>{tc(v)}</StatusPill> },
                { key: "confidence", label: "Confidence", render: (v) => <div className="confidence-bar"><div className="confidence-bar__fill" style={{ width: `${v}%` }} /><span>{v}%</span></div> },
                { key: "tlp", label: "TLP", render: (v) => <span className={`tlp-badge tlp-badge--${v}`}>{v.toUpperCase()}</span> },
                { key: "first_seen_at", label: "First Seen", render: fdt },
                { key: "_actions", label: "", render: (_, row) => (
                  <ActionMenu actions={[
                    { label: "View details", onClick: () => setDetail(row) },
                    { label: enriching === row.id ? "Enriching…" : "Enrich", onClick: () => handleEnrich(row), disabled: enriching === row.id },
                  ]} />
                )},
              ]} />
              <Pagination total={total} page={page} perPage={PER_PAGE} onChange={handlePageChange} />
            </>
          )}
      </Panel>

      {detail && (
        <Drawer title={`IoC — ${detail.type.toUpperCase()}`} onClose={() => setDetail(null)}>
          <div className="detail-section">
            <div className="ioc-value-display">{detail.value}</div>
            <DetailRow label="Type" value={detail.type.toUpperCase()} />
            <DetailRow label="Severity" value={<StatusPill tone={severityTone(detail.severity)}>{tc(detail.severity)}</StatusPill>} />
            <DetailRow label="Confidence" value={`${detail.confidence}%`} />
            <DetailRow label="TLP" value={<span className={`tlp-badge tlp-badge--${detail.tlp}`}>{detail.tlp.toUpperCase()}</span>} />
            <DetailRow label="Source type" value={tc(detail.source_type)} />
            <DetailRow label="Active" value={detail.is_active ? "Yes" : "No"} />
            <DetailRow label="First seen" value={fdt(detail.first_seen_at)} />
            <DetailRow label="Last seen" value={fdt(detail.last_seen_at)} />
            {detail.description && <div className="detail-description">{detail.description}</div>}
            {detail.enrichment ? (
              <div className="detail-json">
                <div className="detail-json__label">Enrichment data</div>
                <pre>{JSON.stringify(detail.enrichment, null, 2)}</pre>
              </div>
            ) : (
              <button className="portal-button portal-button--secondary" style={{ marginTop: "1rem" }}
                onClick={() => handleEnrich(detail)} disabled={enriching === detail.id}>
                {enriching === detail.id ? "Enriching…" : "Enrich this IoC"}
              </button>
            )}
          </div>
        </Drawer>
      )}
    </div>
  );
}

// ─── Alerts ───────────────────────────────────────────────────────────────────
function AdminAlertsView() {
  const toast = useToast();
  const [data, setData] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [statusFilter, setStatusFilter] = useState(null);
  const [severityFilter, setSeverityFilter] = useState(null);
  const [search, setSearch] = useState("");
  const [detail, setDetail] = useState(null);
  const [updatingStatus, setUpdatingStatus] = useState(false);

  const load = useCallback(() => {
    setLoading(true);
    const params = {};
    if (statusFilter) params.status = statusFilter;
    if (severityFilter) params.severity = severityFilter;
    alerts.list(params).then((r) => { setData(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed")).finally(() => setLoading(false));
  }, [statusFilter, severityFilter]);

  useEffect(() => { load(); }, [load]);

  const handleStatusUpdate = async (alertId, newStatus) => {
    setUpdatingStatus(true);
    try {
      const r = await alerts.updateStatus(alertId, newStatus);
      toast(`Alert marked as ${tc(newStatus)}`, "success");
      setData((prev) => prev.map((a) => a.id === alertId ? r.data : a));
      if (detail?.id === alertId) setDetail(r.data);
    } catch (e) { toast(e.response?.data?.detail || "Failed", "error"); }
    finally { setUpdatingStatus(false); }
  };

  const STATUS_OPTS = [
    { value: "open", label: "Open" }, { value: "investigating", label: "Investigating" },
    { value: "resolved", label: "Resolved" }, { value: "false_positive", label: "False Positive" },
  ];
  const SEV_OPTS = ["critical","high","medium","low","info"].map((v) => ({ value: v, label: tc(v) }));

  const filtered = data.filter((a) => !search || a.title.toLowerCase().includes(search.toLowerCase()));

  return (
    <div className="portal-page-grid">
      <PortalPageHeader eyebrow="Admin" title="Alerts" subtitle="SOC triage queue — review, investigate, resolve." />
      <Panel
        title={`${data.length} alert${data.length !== 1 ? "s" : ""}`}
        actions={
          <div className="panel-actions-row">
            <SearchBar value={search} onChange={setSearch} placeholder="Search alerts…" />
            <FilterSelect value={statusFilter} onChange={setStatusFilter} options={STATUS_OPTS} placeholder="All statuses" />
            <FilterSelect value={severityFilter} onChange={setSeverityFilter} options={SEV_OPTS} placeholder="All severities" />
            <button className="portal-button portal-button--secondary" onClick={load}>Refresh</button>
          </div>
        }
      >
        {loading ? <LoadingState /> : error ? <ErrorState label="Could not load alerts." detail={error} onRetry={load} /> :
          filtered.length === 0 ? <EmptyState label="No alerts match your filters." /> : (
            <DataTable rowKey="id" rows={filtered} onRowClick={setDetail} columns={[
              { key: "title", label: "Alert" },
              { key: "severity", label: "Severity", render: (v) => <StatusPill tone={severityTone(v)}>{tc(v)}</StatusPill> },
              { key: "status", label: "Workflow", render: (v) => <StatusPill tone={statusTone(v)}>{tc(v)}</StatusPill> },
              { key: "mitre_technique_id", label: "MITRE", render: (v) => v ? <code>{v}</code> : "—" },
              { key: "created_at", label: "Created", render: fdt },
              { key: "_actions", label: "", render: (_, row) => (
                <ActionMenu actions={[
                  { label: "View details", onClick: () => setDetail(row) },
                  "divider",
                  { label: "Mark: Investigating", onClick: () => handleStatusUpdate(row.id, "investigating"), disabled: row.status === "investigating" },
                  { label: "Mark: Resolved", onClick: () => handleStatusUpdate(row.id, "resolved"), disabled: row.status === "resolved" },
                  { label: "Mark: False Positive", onClick: () => handleStatusUpdate(row.id, "false_positive"), disabled: row.status === "false_positive" },
                  { label: "Reopen", onClick: () => handleStatusUpdate(row.id, "open"), disabled: row.status === "open" },
                ]} />
              )},
            ]} />
          )}
      </Panel>

      {detail && (
        <Drawer title={detail.title} onClose={() => setDetail(null)}>
          <div className="detail-section">
            <div className="alert-status-actions">
              {["open","investigating","resolved","false_positive"].map((s) => (
                <button key={s}
                  className={`portal-button portal-button--sm ${detail.status === s ? "portal-button--primary" : "portal-button--secondary"}`}
                  onClick={() => handleStatusUpdate(detail.id, s)}
                  disabled={detail.status === s || updatingStatus}
                >{tc(s)}</button>
              ))}
            </div>
            <DetailRow label="Severity" value={<StatusPill tone={severityTone(detail.severity)}>{tc(detail.severity)}</StatusPill>} />
            <DetailRow label="Status" value={<StatusPill tone={statusTone(detail.status)}>{tc(detail.status)}</StatusPill>} />
            <DetailRow label="Client" value={detail.client_id} mono />
            <DetailRow label="MITRE technique" value={detail.mitre_technique_id} mono />
            <DetailRow label="TheHive case" value={detail.thehive_case_id} mono />
            <DetailRow label="Created" value={fdt(detail.created_at)} />
            <DetailRow label="Updated" value={fdt(detail.updated_at)} />
            <DetailRow label="Validated by" value={detail.validated_by} mono />
            <DetailRow label="Validated at" value={fdt(detail.validated_at)} />
            {detail.description && (
              <div className="detail-description">
                <div className="detail-json__label">Description</div>
                <p>{detail.description}</p>
              </div>
            )}
            {detail.raw_log_ref && (
              <div className="detail-json">
                <div className="detail-json__label">Raw log reference</div>
                <pre>{detail.raw_log_ref}</pre>
              </div>
            )}
          </div>
        </Drawer>
      )}
    </div>
  );
}

// ─── Reports ──────────────────────────────────────────────────────────────────
function AdminReportsView() {
  const toast = useToast();
  const [data, setData] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [statusFilter, setStatusFilter] = useState(null);
  const [typeFilter, setTypeFilter] = useState(null);
  const [detail, setDetail] = useState(null);
  const [downloading, setDownloading] = useState(null);

  const load = useCallback(() => {
    setLoading(true);
    const params = {};
    if (statusFilter) params.status = statusFilter;
    if (typeFilter) params.type = typeFilter;
    reports.list(params).then((r) => { setData(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed")).finally(() => setLoading(false));
  }, [statusFilter, typeFilter]);

  useEffect(() => { load(); }, [load]);

  const handleDownload = async (report) => {
    setDownloading(report.id);
    try {
      const r = await reports.download(report.id);
      const url = URL.createObjectURL(new Blob([r.data], { type: "application/pdf" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = `report-${report.id.slice(0, 8)}.pdf`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      toast("Download started", "success");
    } catch (e) { toast(e.response?.data?.detail || "Download failed", "error"); }
    finally { setDownloading(null); }
  };

  const STATUS_OPTS = [{ value: "generating", label: "Generating" }, { value: "ready", label: "Ready" }, { value: "failed", label: "Failed" }];
  const TYPE_OPTS = [
    { value: "threat_hunt", label: "Threat Hunt" }, { value: "executive_summary", label: "Executive Summary" },
    { value: "ioc_report", label: "IoC Report" }, { value: "incident", label: "Incident" },
  ];

  return (
    <div className="portal-page-grid">
      <PortalPageHeader eyebrow="Admin" title="Reports" subtitle="Generated PDF threat intelligence reports." />
      <Panel
        title={`${data.length} report${data.length !== 1 ? "s" : ""}`}
        actions={
          <div className="panel-actions-row">
            <FilterSelect value={statusFilter} onChange={setStatusFilter} options={STATUS_OPTS} placeholder="All statuses" />
            <FilterSelect value={typeFilter} onChange={setTypeFilter} options={TYPE_OPTS} placeholder="All types" />
            <button className="portal-button portal-button--secondary" onClick={load}>Refresh</button>
          </div>
        }
      >
        {loading ? <LoadingState /> : error ? <ErrorState label="Could not load reports." detail={error} onRetry={load} /> :
          data.length === 0 ? <EmptyState label="No reports yet." detail="Reports are generated automatically at the end of a full hunt." /> : (
            <DataTable rowKey="id" rows={data} onRowClick={setDetail} columns={[
              { key: "title", label: "Title" },
              { key: "report_type", label: "Type", render: (v) => tc(v) },
              { key: "status", label: "Status", render: (v) => <StatusPill tone={statusTone(v)}>{tc(v)}</StatusPill> },
              { key: "file_size_bytes", label: "Size", render: fsize },
              { key: "created_at", label: "Created", render: fdt },
              { key: "_dl", label: "", render: (_, row) => (
                row.status === "ready" ? (
                  <button className="portal-button portal-button--secondary portal-button--sm"
                    onClick={(e) => { e.stopPropagation(); handleDownload(row); }}
                    disabled={downloading === row.id}>
                    {downloading === row.id ? "…" : "↓ Download"}
                  </button>
                ) : null
              )},
            ]} />
          )}
      </Panel>

      {detail && (
        <Drawer title={detail.title} onClose={() => setDetail(null)}>
          <div className="detail-section">
            <DetailRow label="Type" value={tc(detail.report_type)} />
            <DetailRow label="Status" value={<StatusPill tone={statusTone(detail.status)}>{tc(detail.status)}</StatusPill>} />
            <DetailRow label="Client" value={detail.client_id} mono />
            <DetailRow label="Hunting job" value={detail.hunting_job_id} mono />
            <DetailRow label="File size" value={fsize(detail.file_size_bytes)} />
            <DetailRow label="Period" value={detail.period_start && detail.period_end ? `${detail.period_start} → ${detail.period_end}` : "—"} />
            <DetailRow label="Created" value={fdt(detail.created_at)} />
            <DetailRow label="MinIO key" value={detail.minio_object_key} mono />
            {detail.status === "ready" && (
              <button className="portal-button portal-button--primary" style={{ marginTop: "1rem" }}
                onClick={() => handleDownload(detail)} disabled={downloading === detail.id}>
                {downloading === detail.id ? "Getting link…" : "↓ Download PDF"}
              </button>
            )}
          </div>
        </Drawer>
      )}
    </div>
  );
}

// ─── Platform ─────────────────────────────────────────────────────────────────
function IntegCard({ name, url, status, detail, linkHref }) {
  return (
    <div className={`integr-card integr-card--${status}`}>
      <div className="integr-card__header">
        <span className="integr-card__name">{name}</span>
        <span className={`integr-card__dot integr-card__dot--${status}`} />
      </div>
      <div className="integr-card__detail">{detail}</div>
      {linkHref && (
        <a className="integr-card__link" href={linkHref} target="_blank" rel="noreferrer">Open UI →</a>
      )}
    </div>
  );
}

function AdminPlatformView() {
  const [serviceHealth, setServiceHealth] = useState([]);
  const [healthError, setHealthError] = useState("");
  const [observability, setObservability] = useState(null);
  const [observabilityLoading, setObservabilityLoading] = useState(true);
  const [observabilityError, setObservabilityError] = useState("");
  useEffect(() => {
    platform.health()
      .then((response) => {
        setServiceHealth(response.data.services || []);
        setHealthError("");
      })
      .catch((error) => setHealthError(error.response?.data?.detail || "Could not load platform health."));

    platform.observability()
      .then((response) => {
        setObservability(response.data);
        setObservabilityError("");
      })
      .catch((error) => setObservabilityError(error.response?.data?.detail || "Could not load Grafana metrics."))
      .finally(() => setObservabilityLoading(false));
  }, []);

  const host = window.location.hostname;
  const healthByName = Object.fromEntries(serviceHealth.map((service) => [service.name, service]));
  const service = (name, fallbackDetail) => healthByName[name] || { name, status: "warn", detail: fallbackDetail };

  return (
    <div className="portal-page-grid">
      <PortalPageHeader eyebrow="Admin" title="Platform" subtitle="Integration status and external service links." />

      <GrafanaOperationsPanel
        observability={observability}
        loading={observabilityLoading}
        error={observabilityError}
      />

      <div className="integr-grid">
        {healthError ? <div className="config-note config-note--warn">{healthError}</div> : null}
        <IntegCard name="Backend API" status={service("Backend API", "Checking").status} detail={service("Backend API", "Checking").detail} />
        <IntegCard name="PostgreSQL" status={service("PostgreSQL", "Checking").status} detail={service("PostgreSQL", "Checking").detail} />
        <IntegCard name="Elasticsearch" status={service("Elasticsearch", "Checking").status} detail={service("Elasticsearch", "Checking").detail} />
        <IntegCard name="Kibana" status={service("Kibana", "Checking").status} detail={service("Kibana", "Checking").detail} linkHref={`http://${host}:5601`} />
        <IntegCard name="Logstash" status={service("Logstash", "Checking").status} detail={service("Logstash", "Checking").detail} />
        <IntegCard name="MISP" status={service("MISP", "Checking").status} detail={service("MISP", "Checking").detail} linkHref={`http://${host}:8081`} />
        <IntegCard name="OpenCTI" status={service("OpenCTI", "Checking").status} detail={service("OpenCTI", "Checking").detail} linkHref={`http://${host}:8080`} />
        <IntegCard name="TheHive" status={service("TheHive", "Checking").status} detail={service("TheHive", "Checking").detail} linkHref={`http://${host}:9002`} />
        <IntegCard name="Cortex" status={service("Cortex", "Checking").status} detail={service("Cortex", "Checking").detail} linkHref={`http://${host}:9001`} />
        <IntegCard name="Grafana" status={service("Grafana", "Checking").status} detail={service("Grafana", "Checking").detail} linkHref={`http://${host}:3001`} />
        <IntegCard name="Prometheus" status={service("Prometheus", "Checking").status} detail={service("Prometheus", "Checking").detail} linkHref={`http://${host}:9090`} />
        <IntegCard name="Postgres Exporter" status={service("Postgres Exporter", "Checking").status} detail={service("Postgres Exporter", "Checking").detail} />
        <IntegCard name="Redis Exporter" status={service("Redis Exporter", "Checking").status} detail={service("Redis Exporter", "Checking").detail} />
        <IntegCard name="RabbitMQ Metrics" status={service("RabbitMQ Metrics", "Checking").status} detail={service("RabbitMQ Metrics", "Checking").detail} />
        <IntegCard name="Elasticsearch Exporter" status={service("Elasticsearch Exporter", "Checking").status} detail={service("Elasticsearch Exporter", "Checking").detail} />
        <IntegCard name="Container Metrics" status={service("Container Metrics", "Checking").status} detail={service("Container Metrics", "Checking").detail} />
        <IntegCard name="Host Metrics" status={service("Host Metrics", "Checking").status} detail={service("Host Metrics", "Checking").detail} />
        <IntegCard name="MinIO" status={service("MinIO", "Checking").status} detail={service("MinIO", "Checking").detail} linkHref={`http://${host}:9101`} />
        <IntegCard name="RabbitMQ" status={service("RabbitMQ", "Checking").status} detail={service("RabbitMQ", "Checking").detail} linkHref={`http://${host}:15672`} />
        <IntegCard name="Ollama" status={service("Ollama", "Checking").status} detail={service("Ollama", "Checking").detail} />
        <IntegCard name="Vault" status={service("Vault", "Checking").status} detail={service("Vault", "Checking").detail} linkHref={`http://${host}:8200`} />
        <IntegCard name="Shuffle SOAR" status={service("Shuffle SOAR", "Not configured").status} detail={service("Shuffle SOAR", "Not configured").detail} linkHref={`http://${host}:3003`} />
        <IntegCard name="WireGuard VPN" status={service("WireGuard VPN", "Profile not running").status} detail={service("WireGuard VPN", "Profile not running").detail} />
        <IntegCard name="MITRE Navigator" status={service("MITRE Navigator", "Checking").status} detail={service("MITRE Navigator", "Checking").detail} linkHref={`http://${host}:8082`} />
        <IntegCard name="TheHive License" status={service("TheHive License", "Checking").status} detail={service("TheHive License", "Checking").detail} />
      </div>

      <Panel title="Configuration notes" subtitle="Items requiring manual configuration">
        <div className="config-notes">
          <div className="config-note config-note--warn">
            <strong>MISP API key</strong> — Set <code>MISP_KEY</code> in <code>.env</code> with a valid MISP automation key to enable MISP intelligence sync.
          </div>
          <div className="config-note config-note--warn">
            <strong>OpenCTI token</strong> — Set <code>OPENCTI_TOKEN</code> to a valid admin token to enable OpenCTI synchronization.
          </div>
          <div className="config-note config-note--info">
            <strong>OTX / Abuse.ch keys</strong> — Set <code>OTX_API_KEY</code> and <code>ABUSE_CH_AUTH_KEY</code> to enable those feeds.
          </div>
        </div>
      </Panel>
    </div>
  );
}

// ─── Secureworks XDR ─────────────────────────────────────────────────────────
function AdminSecureworksView() {
  const toast = useToast();
  const [clients_list, setClientsList] = useState([]);
  const [selectedClient, setSelectedClient] = useState("");
  const [config, setConfig] = useState(null);
  const [swAlerts, setSwAlerts] = useState([]);
  const [swInvs, setSwInvs] = useState([]);
  const [loading, setLoading] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [testing, setTesting] = useState(false);

  useEffect(() => {
    clients.list().then((r) => {
      const list = r.data || [];
      setClientsList(list);
      if (list.length > 0) setSelectedClient(String(list[0].id));
    }).catch(() => {});
  }, []);

  useEffect(() => {
    if (!selectedClient) return;
    setLoading(true);
    Promise.all([
      secureworks.getConfig(selectedClient).catch(() => ({ data: null })),
      secureworks.alerts(selectedClient, { limit: 50 }).catch(() => ({ data: [] })),
      secureworks.investigations(selectedClient, { limit: 50 }).catch(() => ({ data: [] })),
    ]).then(([cfgRes, alRes, invRes]) => {
      setConfig(cfgRes.data);
      setSwAlerts(alRes.data || []);
      setSwInvs(invRes.data || []);
    }).finally(() => setLoading(false));
  }, [selectedClient]);

  function handleTest() {
    if (!selectedClient) return;
    setTesting(true);
    secureworks.test(selectedClient)
      .then(() => toast("Connection test passed", "success"))
      .catch((e) => toast(e.response?.data?.detail || "Connection test failed", "error"))
      .finally(() => setTesting(false));
  }

  function handleSync() {
    if (!selectedClient) return;
    setSyncing(true);
    secureworks.sync(selectedClient)
      .then(() => toast("Sync triggered", "success"))
      .catch((e) => toast(e.response?.data?.detail || "Sync failed", "error"))
      .finally(() => setSyncing(false));
  }

  const clientOptions = clients_list.map((c) => ({ value: String(c.id), label: c.name }));

  return (
    <div className="portal-page-grid">
      <PortalPageHeader eyebrow="Integrations" title="Secureworks Taegis XDR" subtitle="Manage Secureworks XDR connection and view synced data." />

      <Panel title="Client" subtitle="Select a client to manage its Secureworks configuration">
        <FormField label="Client">
          <FormSelect value={selectedClient} onChange={(v) => setSelectedClient(v)} options={clientOptions} />
        </FormField>
      </Panel>

      {config && (
        <Panel title="Connection" subtitle={`Region: ${config.region || "—"}  •  Mode: ${config.mode || "—"}`}>
          <div style={{ display: "flex", gap: 8 }}>
            <button className="btn btn--primary btn--sm" onClick={handleTest} disabled={testing}>{testing ? "Testing…" : "Test Connection"}</button>
            <button className="btn btn--secondary btn--sm" onClick={handleSync} disabled={syncing}>{syncing ? "Syncing…" : "Sync Now"}</button>
          </div>
          <div style={{ marginTop: 12, display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 12 }}>
            <StatCard label="Status" value={tc(config.status || "unknown")} tone={config.status === "ok" ? "teal" : "amber"} />
            <StatCard label="Mode" value={tc(config.mode || "—")} tone="ice" />
            <StatCard label="Last Sync" value={fdt(config.last_success_at)} tone="purple" />
          </div>
        </Panel>
      )}

      {loading ? <LoadingState /> : (
        <>
          <Panel title={`Alerts (${swAlerts.length})`} subtitle="Synced from Secureworks Taegis XDR">
            <DataTable
              columns={[
                { key: "title", label: "Title" },
                { key: "severity", label: "Severity", render: (v) => <StatusPill label={tc(v)} tone={severityTone(v)} /> },
                { key: "status", label: "Status", render: (v) => <StatusPill label={tc(v)} tone={statusTone(v)} /> },
                { key: "created_at", label: "Created", render: (v) => fdt(v) },
              ]}
              rows={swAlerts}
              emptyState={<EmptyState label="No alerts synced" detail="Trigger a sync or check Secureworks configuration." />}
            />
          </Panel>

          <Panel title={`Investigations (${swInvs.length})`} subtitle="Synced from Secureworks Taegis XDR">
            <DataTable
              columns={[
                { key: "title", label: "Title" },
                { key: "priority", label: "Priority", render: (v) => <StatusPill label={tc(v)} tone={severityTone(v)} /> },
                { key: "status", label: "Status", render: (v) => <StatusPill label={tc(v)} tone={statusTone(v)} /> },
                { key: "created_at", label: "Created", render: (v) => fdt(v) },
              ]}
              rows={swInvs}
              emptyState={<EmptyState label="No investigations synced" detail="Trigger a sync to load investigations." />}
            />
          </Panel>
        </>
      )}
    </div>
  );
}

// ─── OpenVAS ──────────────────────────────────────────────────────────────────
function AdminOpenVASView() {
  const toast = useToast();
  const [clients_list, setClientsList] = useState([]);
  const [selectedClient, setSelectedClient] = useState("");
  const [findings, setFindings] = useState([]);
  const [loading, setLoading] = useState(false);
  const [importing, setImporting] = useState(false);

  useEffect(() => {
    clients.list().then((r) => {
      const list = r.data || [];
      setClientsList(list);
      if (list.length > 0) setSelectedClient(String(list[0].id));
    }).catch(() => {});
  }, []);

  useEffect(() => {
    if (!selectedClient) return;
    setLoading(true);
    openvas.findings(selectedClient, { limit: 100 })
      .then((r) => setFindings(r.data || []))
      .catch(() => setFindings([]))
      .finally(() => setLoading(false));
  }, [selectedClient]);

  function handleImport() {
    if (!selectedClient) return;
    setImporting(true);
    openvas.import(selectedClient)
      .then((r) => toast(`Imported ${r.data.findings_imported ?? 0} findings`, "success"))
      .catch((e) => toast(e.response?.data?.detail || "Import failed", "error"))
      .finally(() => setImporting(false));
  }

  const clientOptions = clients_list.map((c) => ({ value: String(c.id), label: c.name }));
  const critCount = findings.filter((f) => f.severity === "critical").length;
  const highCount = findings.filter((f) => f.severity === "high").length;

  return (
    <div className="portal-page-grid">
      <PortalPageHeader eyebrow="Integrations" title="OpenVAS / Greenbone" subtitle="Vulnerability scan findings imported from OpenVAS." />

      <Panel title="Client" subtitle="Select a client to view vulnerability findings">
        <div style={{ display: "flex", gap: 12, alignItems: "flex-end" }}>
          <FormField label="Client" style={{ flex: 1 }}>
            <FormSelect value={selectedClient} onChange={(v) => setSelectedClient(v)} options={clientOptions} />
          </FormField>
          <button className="btn btn--primary btn--sm" onClick={handleImport} disabled={importing} style={{ marginBottom: 4 }}>
            {importing ? "Importing…" : "Import Findings"}
          </button>
        </div>
      </Panel>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 12 }}>
        <StatCard label="Total Findings" value={findings.length} tone="teal" />
        <StatCard label="Critical" value={critCount} tone="red" />
        <StatCard label="High" value={highCount} tone="amber" />
      </div>

      {loading ? <LoadingState /> : (
        <Panel title="Findings" subtitle="Vulnerability findings from OpenVAS scans">
          <DataTable
            columns={[
              { key: "name", label: "Vulnerability" },
              { key: "cve_id", label: "CVE" },
              { key: "severity", label: "Severity", render: (v) => <StatusPill label={tc(v)} tone={severityTone(v)} /> },
              { key: "host", label: "Host" },
              { key: "cvss_score", label: "CVSS", render: (v) => v != null ? v.toFixed(1) : "—" },
              { key: "scanned_at", label: "Scanned", render: (v) => fd(v) },
            ]}
            rows={findings}
            emptyState={<EmptyState label="No findings" detail="Import findings to populate this table." />}
          />
        </Panel>
      )}
    </div>
  );
}

// ─── Source Health ────────────────────────────────────────────────────────────
function AdminSourceHealthView() {
  const [sources_list, setSources] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    setLoading(true);
    sourceHealth.list()
      .then((r) => { setSources(r.data || []); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Could not load source health."))
      .finally(() => setLoading(false));
  }, []);

  const okCount = sources_list.filter((s) => s.status === "ok").length;
  const warnCount = sources_list.filter((s) => s.status === "warn").length;
  const errCount = sources_list.filter((s) => s.status === "error" || s.status === "err").length;

  return (
    <div className="portal-page-grid">
      <PortalPageHeader eyebrow="Integrations" title="Source Health" subtitle="Real-time status of all configured intelligence sources." />

      <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 12 }}>
        <StatCard label="Healthy" value={okCount} tone="teal" />
        <StatCard label="Warning" value={warnCount} tone="amber" />
        <StatCard label="Error" value={errCount} tone="red" />
      </div>

      {loading ? <LoadingState /> : error ? <ErrorState label={error} /> : (
        <Panel title={`Sources (${sources_list.length})`} subtitle="Status of each configured source">
          <DataTable
            columns={[
              { key: "name", label: "Source" },
              { key: "type", label: "Type", render: (v) => tc(v) },
              { key: "status", label: "Status", render: (v) => <StatusPill label={tc(v)} tone={v === "ok" ? "success" : v === "warn" ? "warning" : "critical"} /> },
              { key: "detail", label: "Detail" },
              { key: "last_checked_at", label: "Last Check", render: (v) => fdt(v) },
            ]}
            rows={sources_list}
            emptyState={<EmptyState label="No sources configured" detail="Add sources to monitor their health." />}
          />
        </Panel>
      )}
    </div>
  );
}

// ─── Correlation ──────────────────────────────────────────────────────────────
function AdminCorrelationView() {
  const toast = useToast();
  const [clients_list, setClientsList] = useState([]);
  const [selectedClient, setSelectedClient] = useState("");
  const [findings, setFindings] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(false);
  const [running, setRunning] = useState(false);
  const [selected, setSelected] = useState(null);

  useEffect(() => {
    clients.list().then((r) => {
      const list = r.data || [];
      setClientsList(list);
      if (list.length > 0) setSelectedClient(String(list[0].id));
    }).catch(() => {});
  }, []);

  useEffect(() => {
    setLoading(true);
    const params = { page, per_page: PER_PAGE };
    if (selectedClient) params.client_id = selectedClient;
    correlation.findings(params)
      .then((r) => { setFindings(r.data.items || r.data || []); setTotal(r.data.total || (r.data || []).length); })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, [selectedClient, page]);

  function handleRun() {
    if (!selectedClient) return;
    setRunning(true);
    correlation.run(selectedClient)
      .then((r) => toast(`Correlation complete: ${r.data.findings} findings, ${r.data.alerts} alerts`, "success"))
      .catch((e) => toast(e.response?.data?.detail || "Correlation failed", "error"))
      .finally(() => setRunning(false));
  }

  const clientOptions = [{ value: "", label: "All clients" }, ...clients_list.map((c) => ({ value: String(c.id), label: c.name }))];

  return (
    <div className="portal-page-grid">
      <PortalPageHeader eyebrow="Intelligence" title="Correlation Engine" subtitle="Cross-source IoC matching and risk findings." />

      <Panel title="Controls" subtitle="Run correlation for a specific client">
        <div style={{ display: "flex", gap: 12, alignItems: "flex-end" }}>
          <FormField label="Client" style={{ flex: 1 }}>
            <FormSelect value={selectedClient} onChange={(v) => { setSelectedClient(v); setPage(1); }} options={clientOptions} />
          </FormField>
          <button className="btn btn--primary btn--sm" onClick={handleRun} disabled={running || !selectedClient} style={{ marginBottom: 4 }}>
            {running ? "Running…" : "Run Correlation"}
          </button>
        </div>
      </Panel>

      {loading ? <LoadingState /> : (
        <Panel title={`Findings (${total})`} subtitle="Correlated IoC matches with risk scores">
          <DataTable
            columns={[
              { key: "match_type", label: "Type", render: (v) => tc(v) },
              { key: "matched_value", label: "Matched Value" },
              { key: "risk_score", label: "Risk", render: (v) => <StatusPill label={v != null ? String(v) : "—"} tone={v >= 75 ? "critical" : v >= 50 ? "warning" : "info"} /> },
              { key: "severity", label: "Severity", render: (v) => <StatusPill label={tc(v)} tone={severityTone(v)} /> },
              { key: "explanation", label: "Explanation" },
              { key: "created_at", label: "Found", render: (v) => fdt(v) },
            ]}
            rows={findings}
            onRowClick={(row) => setSelected(row)}
            emptyState={<EmptyState label="No findings" detail="Run correlation to discover IoC matches." />}
          />
          <Pagination page={page} total={total} perPage={PER_PAGE} onChange={setPage} />
        </Panel>
      )}

      {selected && (
        <Drawer title="Finding Detail" onClose={() => setSelected(null)}>
          <DetailRow label="Match Type" value={tc(selected.match_type)} />
          <DetailRow label="Matched Value" value={selected.matched_value} />
          <DetailRow label="Risk Score" value={selected.risk_score != null ? String(selected.risk_score) : "—"} />
          <DetailRow label="Severity" value={tc(selected.severity)} />
          <DetailRow label="Source Internal" value={selected.source_internal || "—"} />
          <DetailRow label="Explanation" value={selected.explanation || "—"} />
          <DetailRow label="Recommendation" value={selected.recommendation || "—"} />
          <DetailRow label="Created" value={fdt(selected.created_at)} />
          {selected.score_breakdown && (
            <div style={{ marginTop: 12 }}>
              <strong style={{ fontSize: 12, opacity: 0.7 }}>Score Breakdown</strong>
              <pre style={{ fontSize: 11, marginTop: 4, whiteSpace: "pre-wrap" }}>{JSON.stringify(selected.score_breakdown, null, 2)}</pre>
            </div>
          )}
        </Drawer>
      )}
    </div>
  );
}

// ─── Redirection ──────────────────────────────────────────────────────────────
function AdminRedirectionView() {
  const toast = useToast();
  const [recs, setRecs] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState("pending");
  const [confirm, setConfirm] = useState(null);

  function load() {
    setLoading(true);
    redirection.list({ status: filter || undefined, page, per_page: PER_PAGE })
      .then((r) => { setRecs(r.data.items || r.data || []); setTotal(r.data.total || (r.data || []).length); })
      .catch(() => {})
      .finally(() => setLoading(false));
  }

  useEffect(() => { load(); }, [filter, page]); // eslint-disable-line

  function handleApprove(id) {
    redirection.approve(id)
      .then(() => { toast("Approved", "success"); load(); })
      .catch((e) => toast(e.response?.data?.detail || "Failed", "error"));
  }

  function handleReject(id) {
    redirection.reject(id)
      .then(() => { toast("Rejected", "success"); load(); setConfirm(null); })
      .catch((e) => toast(e.response?.data?.detail || "Failed", "error"));
  }

  const statusOptions = [
    { value: "", label: "All" },
    { value: "pending", label: "Pending" },
    { value: "approved", label: "Approved" },
    { value: "rejected", label: "Rejected" },
  ];

  return (
    <div className="portal-page-grid">
      <PortalPageHeader eyebrow="Response" title="Redirection Recommendations" subtitle="Approval-gated defensive redirection actions." />

      <Panel title="Filter" subtitle="Filter recommendations by status">
        <FormField label="Status">
          <FormSelect value={filter} onChange={(v) => { setFilter(v); setPage(1); }} options={statusOptions} />
        </FormField>
      </Panel>

      {loading ? <LoadingState /> : (
        <Panel title={`Recommendations (${total})`} subtitle="Pending defensive redirection actions awaiting approval">
          <DataTable
            columns={[
              { key: "title", label: "Title" },
              { key: "ioc_value", label: "IoC Value" },
              { key: "action_type", label: "Action", render: (v) => tc(v) },
              { key: "status", label: "Status", render: (v) => <StatusPill label={tc(v)} tone={v === "approved" ? "success" : v === "rejected" ? "critical" : "warning"} /> },
              { key: "created_at", label: "Created", render: (v) => fdt(v) },
              {
                key: "id", label: "Actions", render: (v, row) => row.status === "pending" ? (
                  <div style={{ display: "flex", gap: 6 }}>
                    <button className="btn btn--success btn--xs" onClick={() => handleApprove(v)}>Approve</button>
                    <button className="btn btn--danger btn--xs" onClick={() => setConfirm(v)}>Reject</button>
                  </div>
                ) : null,
              },
            ]}
            rows={recs}
            emptyState={<EmptyState label="No recommendations" detail="Correlation findings generate redirection recommendations." />}
          />
          <Pagination page={page} total={total} perPage={PER_PAGE} onChange={setPage} />
        </Panel>
      )}

      {confirm && (
        <ConfirmDialog
          title="Reject Recommendation"
          message="Are you sure you want to reject this redirection recommendation? This action cannot be undone."
          danger onConfirm={() => handleReject(confirm)}
          onCancel={() => setConfirm(null)}
        />
      )}
    </div>
  );
}

// ─── Audit Logs ───────────────────────────────────────────────────────────────
function AdminAuditLogsView() {
  const [logs, setLogs] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState(null);

  useEffect(() => {
    setLoading(true);
    auditLogs.list({ page, per_page: PER_PAGE, q: search || undefined })
      .then((r) => { setLogs(r.data.items || r.data || []); setTotal(r.data.total || (r.data || []).length); })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, [page, search]);

  return (
    <div className="portal-page-grid">
      <PortalPageHeader eyebrow="System" title="Audit Logs" subtitle="Full audit trail of all platform actions." />

      <Panel title="Search" subtitle="Filter audit log entries">
        <SearchBar value={search} onChange={(v) => { setSearch(v); setPage(1); }} placeholder="Search action, user, entity…" />
      </Panel>

      {loading ? <LoadingState /> : (
        <Panel title={`Events (${total})`} subtitle="Platform audit trail">
          <DataTable
            columns={[
              { key: "action", label: "Action" },
              { key: "user_id", label: "User ID", render: (v) => v ? String(v).slice(0, 8) + "…" : "system" },
              { key: "entity_type", label: "Entity", render: (v) => tc(v || "—") },
              { key: "ip_address", label: "IP" },
              { key: "created_at", label: "Time", render: (v) => fdt(v) },
            ]}
            rows={logs}
            onRowClick={(row) => setSelected(row)}
            emptyState={<EmptyState label="No audit logs" detail="Actions will appear here as users interact with the platform." />}
          />
          <Pagination page={page} total={total} perPage={PER_PAGE} onChange={setPage} />
        </Panel>
      )}

      {selected && (
        <Drawer title="Audit Event" onClose={() => setSelected(null)}>
          <DetailRow label="Action" value={selected.action} />
          <DetailRow label="User ID" value={selected.user_id ? String(selected.user_id) : "system"} />
          <DetailRow label="Entity Type" value={tc(selected.entity_type || "—")} />
          <DetailRow label="Entity ID" value={selected.entity_id ? String(selected.entity_id) : "—"} />
          <DetailRow label="IP Address" value={selected.ip_address || "—"} />
          <DetailRow label="Time" value={fdt(selected.created_at)} />
          {selected.details && (
            <div style={{ marginTop: 12 }}>
              <strong style={{ fontSize: 12, opacity: 0.7 }}>Details</strong>
              <pre style={{ fontSize: 11, marginTop: 4, whiteSpace: "pre-wrap" }}>{JSON.stringify(selected.details, null, 2)}</pre>
            </div>
          )}
        </Drawer>
      )}
    </div>
  );
}

// ─── Root portal ──────────────────────────────────────────────────────────────
export default function AdminPortal() {
  const navigate = useNavigate();
  const { section = "dashboard" } = useParams();
  const { role, user, logout } = useAuth();
  const [alertCount, setAlertCount] = useState(null);

  useEffect(() => {
    alerts.list({ status: "open" }).then((r) => setAlertCount(r.data.length)).catch(() => {});
  }, []);

  const items = ADMIN_ITEMS.map((item) =>
    item.key === "alerts" && alertCount ? { ...item, badge: alertCount, badgeTone: "red" } : item
  );

  const valid = items.some((i) => i.key === section);
  const active = valid ? section : "dashboard";

  if (role !== "admin_soc") return <Navigate to="/login" replace />;
  if (active !== section) return <Navigate to={`/admin/${active}`} replace />;

  const VIEWS = {
    dashboard: <AdminDashboardView navTo={(s) => navigate(`/admin/${s}`)} />,
    launch: <AdminLaunchCenterView navTo={(s) => navigate(`/admin/${s}`)} />,
    clients: <AdminClientsView />,
    sources: <AdminSourcesView />,
    collections: <AdminCollectionsView />,
    secureworks: <AdminSecureworksView />,
    openvas: <AdminOpenVASView />,
    source_health: <AdminSourceHealthView />,
    jobs: <AdminHuntingView navTo={(s) => navigate(`/admin/${s}`)} />,
    iocs: <AdminIoCsView />,
    correlation: <AdminCorrelationView />,
    alerts: <AdminAlertsView />,
    reports: <AdminReportsView />,
    redirection: <AdminRedirectionView />,
    audit_logs: <AdminAuditLogsView />,
    platform: <AdminPlatformView />,
  };

  return (
    <PortalShell
      title="SOC Admin"
      subtitle="SOC operational command interface"
      role={role}
      user={user}
      items={items}
      activeKey={active}
      onNavigate={(s) => navigate(`/admin/${s}`)}
      onLogout={logout}
    >
      {VIEWS[active]}
    </PortalShell>
  );
}

