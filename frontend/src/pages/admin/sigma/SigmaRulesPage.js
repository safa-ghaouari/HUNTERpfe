import React, { useCallback, useEffect, useMemo, useState } from "react";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DataTable, EmptyState, ErrorState, FormField, FormInput, FormSelect, FormTextarea,
  LoadingState, Modal, Panel, PortalPageHeader, SearchBar, StatusPill, useToast,
} from "../../../components/PortalShell";
import { clients } from "../../../services/clientsApi";
import { sigma } from "../../../services/sigmaApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "-"; }

function detailOf(err, fallback) {
  const detail = err.response?.data?.detail;
  return Array.isArray(detail) ? detail.map((d) => d.msg).join("; ") : detail || fallback;
}

function toneForStatus(status) {
  if (status === "success") return "success";
  if (status === "failed") return "critical";
  if (status === "unavailable" || status === "disabled") return "warning";
  if (status === "running") return "info";
  return "neutral";
}

function SigmaImportModal({ onClose, onSaved }) {
  const toast = useToast();
  const [yamlText, setYamlText] = useState("");
  const [enabled, setEnabled] = useState("true");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  async function submit(e) {
    e.preventDefault();
    if (!yamlText.trim()) {
      setError("Paste one Sigma YAML rule.");
      return;
    }

    setSaving(true);
    setError("");
    try {
      await sigma.importRule({ yaml_text: yamlText, enabled: enabled === "true" });
      toast("Sigma rule imported.", "success");
      onSaved();
      onClose();
    } catch (err) {
      setError(detailOf(err, "Import failed."));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal title="Import Sigma Rule" subtitle="Paste one Sigma YAML rule." onClose={onClose} size="lg">
      <form onSubmit={submit}>
        {error ? <div className="login-error" style={{ marginBottom: ".75rem" }}>{error}</div> : null}
        <FormField label="Rule YAML" required>
          <FormTextarea value={yamlText} onChange={setYamlText} rows={14} placeholder="title: Suspicious PowerShell..." />
        </FormField>
        <FormField label="Initial state">
          <FormSelect
            value={enabled}
            onChange={setEnabled}
            options={[
              { value: "true", label: "Enabled" },
              { value: "false", label: "Disabled" },
            ]}
          />
        </FormField>
        <div className="modal-footer">
          <button type="button" className="portal-button portal-button--secondary" onClick={onClose}>Cancel</button>
          <button type="submit" className="portal-button portal-button--primary" disabled={saving}>
            {saving ? "Importing..." : "Import rule"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function SigmaRunModal({ rule, clientsList, onClose, onRan }) {
  const toast = useToast();
  const [clientId, setClientId] = useState("");
  const [maxMatches, setMaxMatches] = useState("50");
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  async function submit(e) {
    e.preventDefault();
    const limit = parseInt(maxMatches, 10);
    if (!clientId) {
      setError("Choose a client.");
      return;
    }
    if (Number.isNaN(limit) || limit < 0 || limit > 500) {
      setError("Max matches must be between 0 and 500.");
      return;
    }

    setRunning(true);
    setError("");
    try {
      const r = await sigma.runRule(rule.id, {
        client_id: clientId,
        backend: "elasticsearch",
        max_matches: limit,
      });
      setResult(r.data);
      toast(`Sigma run recorded: ${r.data.status}.`, r.data.status === "success" ? "success" : "info");
      onRan();
    } catch (err) {
      setError(detailOf(err, "Run failed."));
    } finally {
      setRunning(false);
    }
  }

  return (
    <Modal title="Run Sigma Rule" subtitle={rule.title} onClose={onClose}>
      <form onSubmit={submit}>
        {error ? <div className="login-error" style={{ marginBottom: ".75rem" }}>{error}</div> : null}
        <FormField label="Client" required>
          <FormSelect
            value={clientId}
            onChange={setClientId}
            placeholder="Choose client"
            options={clientsList.map((c) => ({ value: c.id, label: c.name }))}
          />
        </FormField>
        <FormField label="Max matches">
          <FormInput type="number" value={maxMatches} onChange={setMaxMatches} />
        </FormField>
        {result ? (
          <Panel title="Run result">
            <div style={{ display: "flex", gap: ".75rem", alignItems: "center", flexWrap: "wrap" }}>
              <StatusPill tone={toneForStatus(result.status)}>{result.status}</StatusPill>
              <span style={{ color: "var(--text-2)", fontSize: ".9rem" }}>{result.message}</span>
              <span style={{ color: "var(--text-2)", fontSize: ".9rem" }}>{result.matches?.length || 0} returned matches</span>
            </div>
          </Panel>
        ) : null}
        <div className="modal-footer">
          <button type="button" className="portal-button portal-button--secondary" onClick={onClose}>Close</button>
          <button type="submit" className="portal-button portal-button--primary" disabled={running}>
            {running ? "Running..." : "Run rule"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

export default function SigmaRulesPage() {
  const toast = useToast();
  const [rules, setRules] = useState([]);
  const [executions, setExecutions] = useState([]);
  const [matches, setMatches] = useState([]);
  const [clientsList, setClientsList] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [enabledFilter, setEnabledFilter] = useState("");
  const [showImport, setShowImport] = useState(false);
  const [runRule, setRunRule] = useState(null);

  const load = useCallback(() => {
    setLoading(true);
    const params = {};
    if (enabledFilter !== "") params.enabled = enabledFilter === "true";

    Promise.all([
      sigma.listRules(params),
      sigma.listExecutions({ limit: 25 }),
      sigma.listResults({ limit: 25 }),
      clients.list().catch(() => ({ data: [] })),
    ])
      .then(([rulesR, executionsR, matchesR, clientsR]) => {
        setRules(rulesR.data || []);
        setExecutions(executionsR.data || []);
        setMatches(matchesR.data || []);
        setClientsList(clientsR.data || []);
        setError("");
      })
      .catch((err) => setError(detailOf(err, "Failed to load Sigma data.")))
      .finally(() => setLoading(false));
  }, [enabledFilter]);

  useEffect(() => { load(); }, [load]);

  const clientMap = useMemo(() => {
    const map = {};
    clientsList.forEach((c) => { map[c.id] = c.name; });
    return map;
  }, [clientsList]);

  const filtered = rules.filter((rule) => {
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      (rule.title || "").toLowerCase().includes(q) ||
      (rule.rule_id || "").toLowerCase().includes(q) ||
      (rule.level || "").toLowerCase().includes(q) ||
      (rule.mitre_techniques || []).some((t) => t.toLowerCase().includes(q))
    );
  });

  async function toggleRule(rule) {
    try {
      if (rule.enabled) await sigma.disableRule(rule.id);
      else await sigma.enableRule(rule.id);
      toast(rule.enabled ? "Rule disabled." : "Rule enabled.", "success");
      load();
    } catch (err) {
      toast(detailOf(err, "Could not update rule."), "error");
    }
  }

  return (
    <AdminLayout>
      {showImport ? <SigmaImportModal onClose={() => setShowImport(false)} onSaved={load} /> : null}
      {runRule ? (
        <SigmaRunModal
          rule={runRule}
          clientsList={clientsList}
          onClose={() => setRunRule(null)}
          onRan={load}
        />
      ) : null}

      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Detection Engineering"
          title="Sigma Rules"
          subtitle={`${rules.length} rule${rules.length !== 1 ? "s" : ""} configured`}
          actions={
            <div style={{ display: "flex", gap: ".5rem", flexWrap: "wrap" }}>
              <button className="portal-button portal-button--secondary" onClick={load}>Refresh</button>
              <button className="portal-button portal-button--primary" onClick={() => setShowImport(true)}>Import rule</button>
            </div>
          }
        />

        <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
          <SearchBar value={search} onChange={setSearch} placeholder="Search title, rule id, MITRE..." />
          <FormSelect
            value={enabledFilter}
            onChange={setEnabledFilter}
            options={[
              { value: "", label: "All rules" },
              { value: "true", label: "Enabled" },
              { value: "false", label: "Disabled" },
            ]}
          />
        </div>

        {loading ? <LoadingState /> :
         error ? <ErrorState label="Could not load Sigma rules." detail={error} onRetry={load} /> :
         filtered.length === 0 ? <EmptyState label="No Sigma rules found." detail={rules.length === 0 ? "Import a rule to start tracking Sigma detections." : "Try clearing filters."} /> : (
          <Panel>
            <DataTable
              rowKey="id"
              rows={filtered}
              columns={[
                { key: "title", label: "Rule", render: (v, row) => <span style={{ fontWeight: 700 }}>{v || row.rule_id}</span> },
                { key: "level", label: "Level", render: (v) => v || "-" },
                { key: "mitre_techniques", label: "MITRE", render: (v) => (v || []).slice(0, 4).join(", ") || "-" },
                { key: "enabled", label: "State", render: (v) => <StatusPill tone={v ? "success" : "neutral"}>{v ? "Enabled" : "Disabled"}</StatusPill> },
                { key: "updated_at", label: "Updated", render: fdt },
                {
                  key: "id",
                  label: "Actions",
                  render: (_id, row) => (
                    <div style={{ display: "flex", gap: ".35rem", flexWrap: "wrap" }}>
                      <button className="portal-button portal-button--secondary portal-button--sm" onClick={(e) => { e.stopPropagation(); setRunRule(row); }}>Run</button>
                      <button className="portal-button portal-button--secondary portal-button--sm" onClick={(e) => { e.stopPropagation(); toggleRule(row); }}>
                        {row.enabled ? "Disable" : "Enable"}
                      </button>
                    </div>
                  ),
                },
              ]}
            />
          </Panel>
        )}

        <Panel title="Recent Executions" subtitle="Latest Sigma run attempts and backend status.">
          {executions.length === 0 ? <EmptyState label="No executions yet." /> : (
            <DataTable
              rowKey="id"
              rows={executions}
              columns={[
                { key: "status", label: "Status", render: (v) => <StatusPill tone={toneForStatus(v)}>{v}</StatusPill> },
                { key: "client_id", label: "Client", render: (v) => clientMap[v] || v },
                { key: "backend", label: "Backend", render: (v) => v || "-" },
                { key: "matches_count", label: "Matches" },
                { key: "started_at", label: "Started", render: fdt },
                { key: "error_message", label: "Message", render: (v) => v || "-" },
              ]}
            />
          )}
        </Panel>

        <Panel title="Recent Matches" subtitle="Stored Sigma evidence returned by successful executions.">
          {matches.length === 0 ? <EmptyState label="No Sigma matches stored." /> : (
            <DataTable
              rowKey="id"
              rows={matches}
              columns={[
                { key: "severity", label: "Severity", render: (v) => v || "-" },
                { key: "client_id", label: "Client", render: (v) => clientMap[v] || v },
                { key: "matched_at", label: "Matched", render: fdt },
                { key: "evidence", label: "Evidence", render: (v) => v?.title || v?.rule_id || "-" },
              ]}
            />
          )}
        </Panel>
      </div>
    </AdminLayout>
  );
}
