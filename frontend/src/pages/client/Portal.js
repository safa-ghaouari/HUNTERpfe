import React, { useCallback, useEffect, useState } from "react";
import { Navigate, useNavigate, useParams } from "react-router-dom";
import PortalShell, {
  DataTable, DetailRow, Drawer, EmptyState, ErrorState,
  FilterSelect, LoadingState, Panel, PortalPageHeader, SearchBar,
  StatCard, StatusPill, useToast,
} from "../../components/PortalShell";
import { useAuth } from "../../contexts/AuthContext";
import { alerts, assets, iocs, notifications, reports } from "../../services/api";

const CLIENT_ITEMS = [
  { key: "dashboard",      label: "Overview",       icon: "dashboard", section: "main" },
  { key: "alerts",         label: "My Alerts",      icon: "alerts",    section: "main" },
  { key: "reports",        label: "Reports",        icon: "reports",   section: "main" },
  { key: "iocs",           label: "Threat Intel",   icon: "iocs",      section: "main" },
  { key: "assets",         label: "Assets",         icon: "platform",  section: "main" },
  { key: "notifications",  label: "Notifications",  icon: "bell",      section: "main" },
];

function tc(v) { return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase()); }
function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }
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
  return { open: "warning", investigating: "info", resolved: "success", false_positive: "neutral",
    generating: "warning", ready: "success", failed: "critical" }[v] || "neutral";
}
function critTone(v) {
  return { critical: "critical", high: "warning", medium: "info", low: "success" }[v] || "neutral";
}

// ── Overview ─────────────────────────────────────────────────────────────────

function ClientDashboardView({ navTo }) {
  const [alertData, setAlertData] = useState([]);
  const [reportData, setReportData] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([alerts.clientList(), reports.clientList()]).then(([a, r]) => {
      setAlertData(a.data); setReportData(r.data);
    }).finally(() => setLoading(false));
  }, []);

  if (loading) return <LoadingState />;

  const openAlerts = alertData.filter((a) => a.status === "open").length;
  const criticalAlerts = alertData.filter((a) => a.severity === "critical").length;

  return (
    <div className="portal-page-grid">
      <PortalPageHeader eyebrow="Client Portal" title="Security Overview" subtitle="Your threat intelligence and incident dashboard." />

      <div className="stats-grid">
        <StatCard label="Open Alerts" value={openAlerts} tone="red" detail={`${criticalAlerts} critical`} />
        <StatCard label="Total Alerts" value={alertData.length} tone="amber" detail="All severity levels" />
        <StatCard label="Reports Ready" value={reportData.filter((r) => r.status === "ready").length} tone="teal" detail={`${reportData.length} total`} />
        <StatCard label="Investigating" value={alertData.filter((a) => a.status === "investigating").length} tone="ice" detail="Active cases" />
      </div>

      <div className="dashboard-grid">
        <Panel title="Recent Alerts" subtitle="Detections in your environment"
          actions={<button className="portal-button portal-button--secondary" onClick={() => navTo("alerts")}>View all</button>}>
          {alertData.length === 0 ? <EmptyState label="No alerts." /> : (
            <DataTable rowKey="id" rows={alertData.slice(0, 6)} columns={[
              { key: "title", label: "Alert" },
              { key: "severity", label: "Severity", render: (v) => <StatusPill tone={severityTone(v)}>{tc(v)}</StatusPill> },
              { key: "status", label: "Status", render: (v) => <StatusPill tone={statusTone(v)}>{tc(v)}</StatusPill> },
              { key: "created_at", label: "Date", render: fdt },
            ]} />
          )}
        </Panel>

        <Panel title="Reports" subtitle="Generated threat intelligence reports"
          actions={<button className="portal-button portal-button--secondary" onClick={() => navTo("reports")}>View all</button>}>
          {reportData.length === 0 ? <EmptyState label="No reports yet." /> : (
            <DataTable rowKey="id" rows={reportData.slice(0, 5)} columns={[
              { key: "title", label: "Title" },
              { key: "report_type", label: "Type", render: (v) => tc(v) },
              { key: "status", label: "Status", render: (v) => <StatusPill tone={statusTone(v)}>{tc(v)}</StatusPill> },
              { key: "created_at", label: "Date", render: fdt },
            ]} />
          )}
        </Panel>
      </div>
    </div>
  );
}

// ── My Alerts ─────────────────────────────────────────────────────────────────

function ClientAlertsView() {
  const [data, setData] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [statusFilter, setStatusFilter] = useState(null);
  const [severityFilter, setSeverityFilter] = useState(null);
  const [search, setSearch] = useState("");
  const [detail, setDetail] = useState(null);

  const load = useCallback(() => {
    setLoading(true);
    const params = {};
    if (statusFilter) params.status = statusFilter;
    if (severityFilter) params.severity = severityFilter;
    alerts.clientList(params).then((r) => { setData(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed")).finally(() => setLoading(false));
  }, [statusFilter, severityFilter]);

  useEffect(() => { load(); }, [load]);

  const STATUS_OPTS = [
    { value: "open", label: "Open" }, { value: "investigating", label: "Investigating" },
    { value: "resolved", label: "Resolved" }, { value: "false_positive", label: "False Positive" },
  ];
  const SEV_OPTS = ["critical","high","medium","low","info"].map((v) => ({ value: v, label: tc(v) }));
  const filtered = data.filter((a) => !search || a.title.toLowerCase().includes(search.toLowerCase()));

  return (
    <div className="portal-page-grid">
      <PortalPageHeader eyebrow="Client Portal" title="My Alerts" subtitle="Security detections in your environment." />
      <Panel title={`${data.length} alerts`}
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
              { key: "status", label: "Status", render: (v) => <StatusPill tone={statusTone(v)}>{tc(v)}</StatusPill> },
              { key: "mitre_technique_id", label: "MITRE", render: (v) => v ? <code>{v}</code> : "—" },
              { key: "created_at", label: "Created", render: fdt },
            ]} />
          )}
      </Panel>

      {detail && (
        <Drawer title={detail.title} onClose={() => setDetail(null)}>
          <div className="detail-section">
            <DetailRow label="Severity" value={<StatusPill tone={severityTone(detail.severity)}>{tc(detail.severity)}</StatusPill>} />
            <DetailRow label="Status" value={<StatusPill tone={statusTone(detail.status)}>{tc(detail.status)}</StatusPill>} />
            <DetailRow label="MITRE technique" value={detail.mitre_technique_id} mono />
            <DetailRow label="TheHive case" value={detail.thehive_case_id} mono />
            <DetailRow label="Created" value={fdt(detail.created_at)} />
            <DetailRow label="Updated" value={fdt(detail.updated_at)} />
            {detail.description && (
              <div className="detail-description">
                <div className="detail-json__label">Description</div>
                <p>{detail.description}</p>
              </div>
            )}
            {detail.raw_log_ref && (
              <div className="detail-json">
                <div className="detail-json__label">Log reference</div>
                <pre>{detail.raw_log_ref}</pre>
              </div>
            )}
          </div>
        </Drawer>
      )}
    </div>
  );
}

// ── Reports ───────────────────────────────────────────────────────────────────

function ClientReportsView() {
  const toast = useToast();
  const [data, setData] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [statusFilter, setStatusFilter] = useState(null);
  const [detail, setDetail] = useState(null);
  const [downloading, setDownloading] = useState(null);

  const load = useCallback(() => {
    setLoading(true);
    const params = {};
    if (statusFilter) params.status = statusFilter;
    reports.clientList(params).then((r) => { setData(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed")).finally(() => setLoading(false));
  }, [statusFilter]);

  useEffect(() => { load(); }, [load]);

  const handleDownload = async (report) => {
    setDownloading(report.id);
    try {
      const r = await reports.clientDownload(report.id);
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

  const STATUS_OPTS = [
    { value: "generating", label: "Generating" }, { value: "ready", label: "Ready" }, { value: "failed", label: "Failed" },
  ];

  return (
    <div className="portal-page-grid">
      <PortalPageHeader eyebrow="Client Portal" title="Reports" subtitle="Your threat intelligence and hunt reports." />
      <Panel title={`${data.length} reports`}
        actions={
          <div className="panel-actions-row">
            <FilterSelect value={statusFilter} onChange={setStatusFilter} options={STATUS_OPTS} placeholder="All statuses" />
            <button className="portal-button portal-button--secondary" onClick={load}>Refresh</button>
          </div>
        }
      >
        {loading ? <LoadingState /> : error ? <ErrorState label="Could not load reports." detail={error} onRetry={load} /> :
          data.length === 0 ? <EmptyState label="No reports available." detail="Reports are generated after threat hunting jobs complete." /> : (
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
            <DetailRow label="File size" value={fsize(detail.file_size_bytes)} />
            <DetailRow label="Period" value={detail.period_start && detail.period_end ? `${detail.period_start} → ${detail.period_end}` : "—"} />
            <DetailRow label="Created" value={fdt(detail.created_at)} />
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

// ── Threat Intel (IoCs) ───────────────────────────────────────────────────────

function ClientIoCsView() {
  const [data, setData] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [typeFilter, setTypeFilter] = useState(null);
  const [severityFilter, setSeverityFilter] = useState(null);
  const [search, setSearch] = useState("");
  const [detail, setDetail] = useState(null);

  const load = useCallback(() => {
    setLoading(true);
    const params = {};
    if (typeFilter) params.type = typeFilter;
    if (severityFilter) params.severity = severityFilter;
    iocs.clientList(params)
      .then((r) => { setData(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed"))
      .finally(() => setLoading(false));
  }, [typeFilter, severityFilter]);

  useEffect(() => { load(); }, [load]);

  const TYPE_OPTS = ["ip", "domain", "hash", "url", "email", "cve"].map((v) => ({ value: v, label: v.toUpperCase() }));
  const SEV_OPTS = ["critical","high","medium","low","info"].map((v) => ({ value: v, label: tc(v) }));
  const filtered = data.filter((i) => !search || i.value.toLowerCase().includes(search.toLowerCase()));

  return (
    <div className="portal-page-grid">
      <PortalPageHeader eyebrow="Client Portal" title="Threat Intelligence" subtitle="Indicators of compromise active in your environment." />
      <Panel title={`${data.length} indicators`}
        actions={
          <div className="panel-actions-row">
            <SearchBar value={search} onChange={setSearch} placeholder="Search indicators…" />
            <FilterSelect value={typeFilter} onChange={setTypeFilter} options={TYPE_OPTS} placeholder="All types" />
            <FilterSelect value={severityFilter} onChange={setSeverityFilter} options={SEV_OPTS} placeholder="All severities" />
            <button className="portal-button portal-button--secondary" onClick={load}>Refresh</button>
          </div>
        }
      >
        {loading ? <LoadingState /> : error ? <ErrorState label="Could not load indicators." detail={error} onRetry={load} /> :
          filtered.length === 0 ? (
            <EmptyState label="No indicators match your filters." detail="Indicators appear here when correlation links them to alerts in your environment." />
          ) : (
            <DataTable rowKey="id" rows={filtered} onRowClick={setDetail} columns={[
              { key: "value", label: "Indicator" },
              { key: "type", label: "Type", render: (v) => v?.toUpperCase() },
              { key: "severity", label: "Severity", render: (v) => <StatusPill tone={severityTone(v)}>{tc(v)}</StatusPill> },
              { key: "confidence", label: "Confidence", render: (v) => `${v}%` },
              { key: "tlp", label: "TLP", render: (v) => <StatusPill tone="neutral">{v?.toUpperCase()}</StatusPill> },
              { key: "first_seen_at", label: "First Seen", render: fdt },
            ]} />
          )}
      </Panel>

      {detail && (
        <Drawer title={detail.value} onClose={() => setDetail(null)}>
          <div className="detail-section">
            <DetailRow label="Type" value={detail.type?.toUpperCase()} />
            <DetailRow label="Severity" value={<StatusPill tone={severityTone(detail.severity)}>{tc(detail.severity)}</StatusPill>} />
            <DetailRow label="TLP" value={<StatusPill tone="neutral">{detail.tlp?.toUpperCase()}</StatusPill>} />
            <DetailRow label="Confidence" value={`${detail.confidence}%`} />
            <DetailRow label="Source" value={detail.source_type} />
            <DetailRow label="Normalized value" value={detail.value_normalized} mono />
            <DetailRow label="First seen" value={fdt(detail.first_seen_at)} />
            <DetailRow label="Last seen" value={fdt(detail.last_seen_at)} />
            {detail.description && (
              <div className="detail-description">
                <div className="detail-json__label">Description</div>
                <p>{detail.description}</p>
              </div>
            )}
            {detail.enrichment && (
              <div className="detail-json">
                <div className="detail-json__label">Enrichment</div>
                <pre>{JSON.stringify(detail.enrichment, null, 2)}</pre>
              </div>
            )}
          </div>
        </Drawer>
      )}
    </div>
  );
}

// ── Assets ────────────────────────────────────────────────────────────────────

function ClientAssetsView() {
  const [data, setData] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [typeFilter, setTypeFilter] = useState(null);
  const [critFilter, setCritFilter] = useState(null);
  const [detail, setDetail] = useState(null);

  const load = useCallback(() => {
    setLoading(true);
    const params = {};
    if (typeFilter) params.asset_type = typeFilter;
    if (critFilter) params.criticality = critFilter;
    assets.clientList(params)
      .then((r) => { setData(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed"))
      .finally(() => setLoading(false));
  }, [typeFilter, critFilter]);

  useEffect(() => { load(); }, [load]);

  const TYPE_OPTS = [
    { value: "server", label: "Server" },
    { value: "workstation", label: "Workstation" },
    { value: "network_device", label: "Network Device" },
    { value: "cloud_instance", label: "Cloud Instance" },
    { value: "other", label: "Other" },
  ];
  const CRIT_OPTS = [
    { value: "critical", label: "Critical" }, { value: "high", label: "High" },
    { value: "medium", label: "Medium" },     { value: "low", label: "Low" },
  ];

  return (
    <div className="portal-page-grid">
      <PortalPageHeader eyebrow="Client Portal" title="Asset Inventory" subtitle="Hosts and devices discovered in your environment." />
      <Panel title={`${data.length} assets`}
        actions={
          <div className="panel-actions-row">
            <FilterSelect value={typeFilter} onChange={setTypeFilter} options={TYPE_OPTS} placeholder="All types" />
            <FilterSelect value={critFilter} onChange={setCritFilter} options={CRIT_OPTS} placeholder="All criticality" />
            <button className="portal-button portal-button--secondary" onClick={load}>Refresh</button>
          </div>
        }
      >
        {loading ? <LoadingState /> : error ? <ErrorState label="Could not load assets." detail={error} onRetry={load} /> :
          data.length === 0 ? (
            <EmptyState label="No assets registered." detail="Assets are discovered automatically when logs are collected or OpenVAS scans run." />
          ) : (
            <DataTable rowKey="id" rows={data} onRowClick={setDetail} columns={[
              { key: "hostname",   label: "Hostname",    render: (v) => v || "—" },
              { key: "ip_address", label: "IP Address",  render: (v) => v ? <code>{v}</code> : "—" },
              { key: "asset_type", label: "Type",        render: (v) => tc(v) },
              { key: "os",         label: "OS",          render: (v) => v || "—" },
              { key: "criticality", label: "Criticality", render: (v) => <StatusPill tone={critTone(v)}>{tc(v)}</StatusPill> },
              { key: "discovered_at", label: "Discovered", render: fdt },
            ]} />
          )}
      </Panel>

      {detail && (
        <Drawer title={detail.hostname || detail.ip_address || "Asset"} onClose={() => setDetail(null)}>
          <div className="detail-section">
            <DetailRow label="Hostname"    value={detail.hostname}   mono />
            <DetailRow label="IP Address"  value={detail.ip_address} mono />
            <DetailRow label="Type"        value={tc(detail.asset_type)} />
            <DetailRow label="OS"          value={detail.os} />
            <DetailRow label="Criticality" value={<StatusPill tone={critTone(detail.criticality)}>{tc(detail.criticality)}</StatusPill>} />
            <DetailRow label="Discovered"  value={fdt(detail.discovered_at)} />
            <DetailRow label="Added"       value={fdt(detail.created_at)} />
          </div>
        </Drawer>
      )}
    </div>
  );
}

// ── Notifications ─────────────────────────────────────────────────────────────

function ClientNotificationsView({ onCountChange }) {
  const toast = useToast();
  const [data, setData] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = useCallback(() => {
    setLoading(true);
    notifications.list()
      .then((r) => { setData(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed"))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => { load(); }, [load]);

  const handleMarkRead = async (id) => {
    try {
      await notifications.markRead(id);
      setData((prev) => prev.map((n) => n.id === id ? { ...n, is_read: true } : n));
      if (onCountChange) onCountChange();
    } catch { toast("Failed to mark notification as read", "error"); }
  };

  const handleMarkAllRead = async () => {
    try {
      await notifications.markAllRead();
      setData((prev) => prev.map((n) => ({ ...n, is_read: true })));
      if (onCountChange) onCountChange();
      toast("All notifications marked as read", "success");
    } catch { toast("Failed to mark all as read", "error"); }
  };

  const unreadCount = data.filter((n) => !n.is_read).length;

  return (
    <div className="portal-page-grid">
      <PortalPageHeader eyebrow="Client Portal" title="Notifications" subtitle="Security alerts and system messages." />
      <Panel title={`${unreadCount} unread`}
        actions={
          <div className="panel-actions-row">
            {unreadCount > 0 && (
              <button className="portal-button portal-button--secondary" onClick={handleMarkAllRead}>
                Mark all read
              </button>
            )}
            <button className="portal-button portal-button--secondary" onClick={load}>Refresh</button>
          </div>
        }
      >
        {loading ? <LoadingState /> : error ? <ErrorState label="Could not load notifications." detail={error} onRetry={load} /> :
          data.length === 0 ? <EmptyState label="No notifications yet." /> : (
            <DataTable rowKey="id" rows={data} columns={[
              { key: "is_read", label: "", render: (v) => v ? null : <StatusPill tone="info">New</StatusPill> },
              { key: "title",   label: "Title" },
              { key: "message", label: "Message" },
              { key: "severity", label: "Severity", render: (v) => v ? <StatusPill tone={severityTone(v)}>{tc(v)}</StatusPill> : "—" },
              { key: "created_at", label: "Date", render: fdt },
              { key: "_action", label: "", render: (_, row) => (
                !row.is_read ? (
                  <button className="portal-button portal-button--secondary portal-button--sm"
                    onClick={(e) => { e.stopPropagation(); handleMarkRead(row.id); }}>
                    Mark read
                  </button>
                ) : null
              )},
            ]} />
          )}
      </Panel>
    </div>
  );
}

// ── Shell ─────────────────────────────────────────────────────────────────────

export default function ClientPortal() {
  const navigate = useNavigate();
  const { section = "dashboard" } = useParams();
  const { role, user, logout } = useAuth();
  const [alertCount, setAlertCount] = useState(null);
  const [notifCount, setNotifCount] = useState(null);

  useEffect(() => {
    alerts.clientList({ status: "open" }).then((r) => setAlertCount(r.data.length)).catch(() => {});
  }, []);

  const refreshNotifCount = useCallback(() => {
    notifications.unreadCount().then((r) => setNotifCount(r.data.unread_count || 0)).catch(() => {});
  }, []);

  useEffect(() => { refreshNotifCount(); }, [refreshNotifCount]);

  const items = CLIENT_ITEMS.map((item) => {
    if (item.key === "alerts" && alertCount) return { ...item, badge: alertCount, badgeTone: "red" };
    if (item.key === "notifications" && notifCount) return { ...item, badge: notifCount, badgeTone: "red" };
    return item;
  });

  const valid = items.some((i) => i.key === section);
  const active = valid ? section : "dashboard";

  if (role !== "client") return <Navigate to="/login" replace />;
  if (active !== section) return <Navigate to={`/client/${active}`} replace />;

  const VIEWS = {
    dashboard:     <ClientDashboardView navTo={(s) => navigate(`/client/${s}`)} />,
    alerts:        <ClientAlertsView />,
    reports:       <ClientReportsView />,
    iocs:          <ClientIoCsView />,
    assets:        <ClientAssetsView />,
    notifications: <ClientNotificationsView onCountChange={refreshNotifCount} />,
  };

  return (
    <PortalShell
      title="Client Workspace"
      subtitle="Your threat intelligence portal"
      role={role}
      user={user}
      items={items}
      activeKey={active}
      onNavigate={(s) => navigate(`/client/${s}`)}
      onLogout={logout}
    >
      {VIEWS[active]}
    </PortalShell>
  );
}
