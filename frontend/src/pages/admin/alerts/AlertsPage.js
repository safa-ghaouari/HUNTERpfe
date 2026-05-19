import React, { useCallback, useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DataTable, EmptyState, ErrorState, FilterSelect, LoadingState,
  Panel, PortalPageHeader, SearchBar,
} from "../../../components/PortalShell";
import AlertSeverityBadge from "../../../components/alerts/AlertSeverityBadge";
import AlertStatusBadge from "../../../components/alerts/AlertStatusBadge";
import AlertVerdictBadge from "../../../components/alerts/AlertVerdictBadge";
import { alerts } from "../../../api/alertsApi";
import { clients } from "../../../api/clientsApi";
import { TriageRulesView } from "./TriageRulesPage";

const TABS = [
  { key: "alerts",       label: "Alerts" },
  { key: "triage-rules", label: "Triage Rules" },
];

function TabBar({ active, onChange }) {
  return (
    <div style={{
      display: "flex", gap: ".4rem", borderBottom: "1px solid var(--border)",
      marginBottom: "1rem", paddingBottom: 0,
    }}>
      {TABS.map((t) => {
        const isActive = active === t.key;
        return (
          <button
            key={t.key}
            type="button"
            onClick={() => onChange(t.key)}
            style={{
              background: "transparent", border: "none", cursor: "pointer",
              padding: ".6rem 1rem", fontSize: ".88rem", fontWeight: 600,
              color: isActive ? "var(--accent, #3b82f6)" : "var(--text-2)",
              borderBottom: isActive ? "2px solid var(--accent, #3b82f6)" : "2px solid transparent",
              marginBottom: -1,
            }}
          >
            {t.label}
          </button>
        );
      })}
    </div>
  );
}

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

const SEVERITY_OPTS = [
  { value: "",         label: "All severities" },
  { value: "critical", label: "Critical" },
  { value: "high",     label: "High" },
  { value: "medium",   label: "Medium" },
  { value: "low",      label: "Low" },
  { value: "info",     label: "Info" },
];

const STATUS_OPTS = [
  { value: "",               label: "All statuses" },
  { value: "open",           label: "Open" },
  { value: "investigating",  label: "Investigating" },
  { value: "suspicious",     label: "Suspicious" },
  { value: "true_positive",  label: "True Positive" },
  { value: "false_positive", label: "False Positive" },
  { value: "escalated",      label: "Escalated" },
  { value: "resolved",       label: "Resolved" },
  { value: "closed",         label: "Closed" },
];

const VERDICT_OPTS = [
  { value: "",               label: "All verdicts" },
  { value: "true_positive",  label: "True Positive" },
  { value: "false_positive", label: "False Positive" },
  { value: "suspicious",     label: "Suspicious" },
  { value: "undetermined",   label: "Undetermined" },
];

export default function AlertsPage() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  // Tab is URL-driven so it's deep-linkable + back-button friendly
  const tabParam = searchParams.get("tab");
  const activeTab = tabParam === "triage-rules" ? "triage-rules" : "alerts";
  const setActiveTab = (key) => {
    const next = new URLSearchParams(searchParams);
    if (key === "alerts") next.delete("tab");
    else next.set("tab", key);
    setSearchParams(next, { replace: true });
  };

  const [data, setData]       = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [clientMap, setClientMap] = useState({});

  const [search,    setSearch]    = useState("");
  const [severity,  setSeverity]  = useState("");
  const [status,    setStatus]    = useState("");
  const [verdict,   setVerdict]   = useState("");
  const [clientId,  setClientId]  = useState(() => searchParams.get("client_id") || "");
  const [clientOpts, setClientOpts] = useState([{ value: "", label: "All clients" }]);

  // Pre-populate from query params (e.g. from hunt results)
  const huntIdParam = searchParams.get("hunt_id");

  useEffect(() => {
    clients.list()
      .then((r) => {
        const list = r.data || [];
        const map = {};
        list.forEach((c) => { map[c.id] = c.name; });
        setClientMap(map);
        setClientOpts([
          { value: "", label: "All clients" },
          ...list.map((c) => ({ value: c.id, label: c.name })),
        ]);
      })
      .catch(() => {});
  }, []);

  const load = useCallback(() => {
    setLoading(true);
    const params = {};
    if (severity)   params.severity  = severity;
    if (status)     params.status    = status;
    if (verdict)    params.verdict   = verdict;
    if (clientId)   params.client_id = clientId;
    if (huntIdParam) params.hunt_id  = huntIdParam;

    alerts.list(params)
      .then((r) => { setData(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load alerts."))
      .finally(() => setLoading(false));
  }, [severity, status, verdict, clientId, huntIdParam]);

  useEffect(() => { load(); }, [load]);

  const filtered = data.filter((a) => {
    if (!search) return true;
    const q = search.toLowerCase();
    return (
      (a.title          || "").toLowerCase().includes(q) ||
      (a.alert_type     || "").toLowerCase().includes(q) ||
      (clientMap[a.client_id] || "").toLowerCase().includes(q)
    );
  });

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Triage"
          title="Alerts"
          subtitle={
            activeTab === "alerts"
              ? `${data.length} alert${data.length !== 1 ? "s" : ""}${huntIdParam ? ` · Hunt ${huntIdParam.slice(0, 8)}…` : ""}`
              : "Auto-launch hunts when alerts match conditions you define"
          }
        />

        <TabBar active={activeTab} onChange={setActiveTab} />

        {activeTab === "alerts" ? (
          <>
            <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
              <SearchBar value={search} onChange={setSearch} placeholder="Search title, type, client…" />
              <FilterSelect value={severity}  onChange={setSeverity}  options={SEVERITY_OPTS}  placeholder="Severity" />
              <FilterSelect value={status}    onChange={setStatus}    options={STATUS_OPTS}    placeholder="Status" />
              <FilterSelect value={verdict}   onChange={setVerdict}   options={VERDICT_OPTS}   placeholder="Verdict" />
              <FilterSelect value={clientId}  onChange={setClientId}  options={clientOpts}     placeholder="Client" />
              <button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>
                Refresh
              </button>
            </div>

            {loading ? <LoadingState /> :
             error   ? <ErrorState label="Could not load alerts." detail={error} onRetry={load} /> :
             filtered.length === 0 ? (
               <EmptyState
                 label="No alerts found."
                 detail={data.length === 0 ? "Alerts are generated automatically from hunt and correlation results." : "Try clearing filters."}
               />
             ) : (
               <Panel>
                 <DataTable
                   rowKey="id"
                   rows={filtered}
                   columns={[
                     { key: "title",            label: "Title",       render: (v) => v || "—" },
                     { key: "client_id",        label: "Client",      render: (v) => clientMap[v] || v || "—" },
                     { key: "severity",         label: "Severity",    render: (v) => <AlertSeverityBadge severity={v} /> },
                     { key: "status",           label: "Status",      render: (v) => <AlertStatusBadge status={v} /> },
                     { key: "verdict",          label: "Verdict",     render: (v) => v ? <AlertVerdictBadge verdict={v} /> : "—" },
                     { key: "confidence_score", label: "Confidence",  render: (v) => v != null ? `${v}%` : "—" },
                     { key: "risk_score",       label: "Risk score",  render: (v) => v != null ? String(v) : "—" },
                     { key: "created_at",       label: "Created",     render: fdt },
                     { key: "updated_at",       label: "Updated",     render: fdt },
                   ]}
                   onRowClick={(row) => navigate(`/admin/alerts/${row.id}`)}
                 />
               </Panel>
             )}
          </>
        ) : (
          <TriageRulesView />
        )}
      </div>
    </AdminLayout>
  );
}
