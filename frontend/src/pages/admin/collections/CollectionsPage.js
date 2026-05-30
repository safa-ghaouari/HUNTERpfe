import React, { useCallback, useEffect, useState } from "react";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DataTable, DetailRow, Drawer, EmptyState, ErrorState, FilterSelect,
  FormField, FormSelect, FormTextarea, LoadingState, Modal, Pagination,
  Panel, PortalPageHeader, SearchBar, StatusPill, useToast,
} from "../../../components/PortalShell";
import { iocs, collections, sources } from "../../../api";

// ── Helpers ──────────────────────────────────────────────────────────────────

function tc(v) { return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase()); }
function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

function severityTone(v) {
  return { critical: "critical", high: "warning", medium: "info", low: "success", info: "neutral" }[v] || "neutral";
}
function statusTone(v) {
  return { failed: "critical", cancelled: "critical", pending: "warning", running: "info", success: "success" }[v] || "neutral";
}

const PER_PAGE = 25;

const SOURCE_TONE = {
  rss: "info", otx: "warning", circl: "success",
  abuse_ch: "critical", manual: "neutral", secureworks: "critical",
  nvd: "warning",
};
const SOURCE_LABEL = {
  rss: "RSS", otx: "OTX", circl: "CIRCL", abuse_ch: "Abuse.ch",
  manual: "Manual", secureworks: "Secureworks", nvd: "NVD",
};
const IOC_LABEL = {
  ip: "IP", domain: "Domain", url: "URL", md5: "MD5", sha1: "SHA1",
  sha256: "SHA256", email: "Email", cve: "CVE", filename: "Filename",
  mutex: "Mutex", other: "Other",
};

const SOURCE_OPTS = [
  { value: "rss",      label: "RSS Feeds" },
  { value: "otx",      label: "AlienVault OTX" },
  { value: "circl",    label: "CIRCL" },
  { value: "abuse_ch", label: "Abuse.ch" },
  { value: "nvd",      label: "NIST NVD" },
];
const TYPE_OPTS  = Object.entries(IOC_LABEL).map(([v, l]) => ({ value: v, label: l }));
const SEV_OPTS   = ["critical", "high", "medium", "low", "info"].map((v) => ({ value: v, label: tc(v) }));

// ── Page ─────────────────────────────────────────────────────────────────────

export default function CollectionsPage() {
  const toast = useToast();

  // IoC list
  const [iocData,  setIocData]  = useState([]);
  const [total,    setTotal]    = useState(0);
  const [loading,  setLoading]  = useState(true);
  const [error,    setError]    = useState("");
  const [page,     setPage]     = useState(1);

  // Filters
  const [sourceFilter,   setSourceFilter]   = useState(null);
  const [typeFilter,     setTypeFilter]     = useState(null);
  const [severityFilter, setSeverityFilter] = useState(null);
  const [search,         setSearch]         = useState("");

  // Supporting data
  const [sourceList,     setSourceList]     = useState([]);
  const [history,        setHistory]        = useState([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [showHistory,    setShowHistory]    = useState(false);

  // UI
  const [detail,      setDetail]      = useState(null);
  const [showTrigger, setShowTrigger] = useState(false);
  const [triggerForm, setTriggerForm] = useState({ source_id: "", seed_text: "" });
  const [submitting,  setSubmitting]  = useState(false);

  // ── Data loading ────────────────────────────────────────────────────────

  const loadIocs = useCallback((pg = 1) => {
    setLoading(true);
    const params = { limit: PER_PAGE, offset: (pg - 1) * PER_PAGE };
    if (sourceFilter)   params.source_type = sourceFilter;
    if (typeFilter)     params.type        = typeFilter;
    if (severityFilter) params.severity    = severityFilter;
    if (search.trim())  params.search      = search.trim();
    iocs.list(params)
      .then((r) => {
        setIocData(r.data);
        setTotal(r.data.length < PER_PAGE
          ? (pg - 1) * PER_PAGE + r.data.length
          : pg * PER_PAGE + 1);
        setError("");
      })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load indicators"))
      .finally(() => setLoading(false));
  }, [sourceFilter, typeFilter, severityFilter, search]);

  useEffect(() => { setPage(1); loadIocs(1); }, [loadIocs]);

  useEffect(() => {
    sources.list().then((r) => setSourceList(r.data)).catch(() => {});
  }, []);

  const loadHistory = useCallback(() => {
    setHistoryLoading(true);
    collections.list()
      .then((r) => setHistory((r.data || []).slice(0, 10)))
      .catch(() => {})
      .finally(() => setHistoryLoading(false));
  }, []);

  const toggleHistory = () => {
    if (!showHistory) loadHistory();
    setShowHistory((v) => !v);
  };

  // ── Trigger modal ───────────────────────────────────────────────────────

  const handleTrigger = async (e) => {
    if (e && typeof e.preventDefault === "function") e.preventDefault();
    if (submitting) return;
    setSubmitting(true);
    try {
      await collections.create({
        source_id: triggerForm.source_id || undefined,
        seed_text: triggerForm.seed_text || undefined,
      });
      // Collection runs asynchronously (it can take ~30–60s). Close the modal,
      // reset the form, and surface the runs history so the queued job is
      // immediately visible (pending → running → success) instead of looking
      // like nothing happened.
      toast("Collection job queued — running in the background", "success");
      setShowTrigger(false);
      setTriggerForm({ source_id: "", seed_text: "" });
      setShowHistory(true);
      loadHistory();
      loadIocs(page);
    } catch (err) {
      toast(err.response?.data?.detail || "Failed to queue collection", "error");
    } finally {
      setSubmitting(false);
    }
  };

  // ── Helpers ─────────────────────────────────────────────────────────────

  const sourceName = (id) =>
    sourceList.find((s) => s.id === id)?.name || (id ? String(id).slice(0, 8) : "All sources");

  // ── Render ───────────────────────────────────────────────────────────────

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Intelligence"
          title="Collections"
          subtitle="Indicators of compromise gathered from threat intelligence feeds."
        />

        {/* ── IoC table ── */}
        <Panel
          title={`Indicators · ${total} total`}
          actions={
            <div className="panel-actions-row">
              <SearchBar
                value={search}
                onChange={(v) => { setSearch(v); setPage(1); }}
                placeholder="Search indicator value…"
              />
              <FilterSelect
                value={sourceFilter}
                onChange={(v) => { setSourceFilter(v); setPage(1); }}
                options={SOURCE_OPTS}
                placeholder="All sources"
              />
              <FilterSelect
                value={typeFilter}
                onChange={(v) => { setTypeFilter(v); setPage(1); }}
                options={TYPE_OPTS}
                placeholder="All types"
              />
              <FilterSelect
                value={severityFilter}
                onChange={(v) => { setSeverityFilter(v); setPage(1); }}
                options={SEV_OPTS}
                placeholder="All severities"
              />
              <button className="portal-button portal-button--primary" onClick={() => setShowTrigger(true)}>
                + Collect
              </button>
              <button className="portal-button portal-button--secondary" onClick={() => loadIocs(page)}>
                Refresh
              </button>
            </div>
          }
        >
          {loading ? (
            <LoadingState />
          ) : error ? (
            <ErrorState label="Could not load indicators." detail={error} onRetry={() => loadIocs(page)} />
          ) : iocData.length === 0 ? (
            <EmptyState label="No indicators match your filters." />
          ) : (
            <>
              <DataTable
                rowKey="id"
                rows={iocData}
                onRowClick={setDetail}
                columns={[
                  {
                    key: "source_type",
                    label: "Source",
                    render: (v) => (
                      <StatusPill tone={SOURCE_TONE[v] || "neutral"}>
                        {SOURCE_LABEL[v] || tc(v)}
                      </StatusPill>
                    ),
                  },
                  {
                    key: "type",
                    label: "Category",
                    render: (v) => (
                      <span className="type-badge">{IOC_LABEL[v] || v.toUpperCase()}</span>
                    ),
                  },
                  {
                    key: "value",
                    label: "Indicator",
                    render: (v) => (
                      <code className="ioc-value" title={v}>
                        {v.length > 55 ? v.slice(0, 52) + "…" : v}
                      </code>
                    ),
                  },
                  {
                    key: "severity",
                    label: "Severity",
                    render: (v) => <StatusPill tone={severityTone(v)}>{tc(v)}</StatusPill>,
                  },
                  {
                    key: "confidence",
                    label: "Confidence",
                    render: (v) => (
                      <div className="confidence-bar">
                        <div className="confidence-bar__fill" style={{ width: `${v}%` }} />
                        <span>{v}%</span>
                      </div>
                    ),
                  },
                  { key: "first_seen_at", label: "First Seen", render: fdt },
                ]}
              />
              <Pagination
                total={total}
                page={page}
                perPage={PER_PAGE}
                onChange={(p) => { setPage(p); loadIocs(p); }}
              />
            </>
          )}
        </Panel>

        {/* ── Run history ── */}
        <Panel
          title="Collection Run History"
          actions={
            <button className="portal-button portal-button--secondary" onClick={toggleHistory}>
              {showHistory ? "Hide" : "Show last 10 runs"}
            </button>
          }
        >
          {!showHistory ? (
            <EmptyState label="Click 'Show last 10 runs' to view recent collection activity." />
          ) : historyLoading ? (
            <LoadingState />
          ) : history.length === 0 ? (
            <EmptyState label="No collection runs recorded yet." />
          ) : (
            <DataTable
              rowKey="id"
              rows={history}
              columns={[
                { key: "id",         label: "Run ID",  render: (v) => <code>{String(v).slice(0, 8)}</code> },
                { key: "source_id",  label: "Source",  render: (v) => sourceName(v) },
                { key: "status",     label: "Status",  render: (v) => <StatusPill tone={statusTone(v)}>{tc(v)}</StatusPill> },
                { key: "started_at", label: "Started", render: fdt },
                { key: "result_summary", label: "New IoCs",
                  render: (v) => v?.iocs_extracted != null ? `+${v.iocs_extracted}` : "—" },
              ]}
            />
          )}
        </Panel>
      </div>

      {/* ── Trigger modal ── */}
      {showTrigger && (
        <Modal title="Trigger Collection" onClose={() => setShowTrigger(false)}>
          <form onSubmit={handleTrigger}>
            <FormField label="Source" hint="Leave blank to run all active sources">
              <FormSelect
                value={triggerForm.source_id}
                onChange={(v) => setTriggerForm((p) => ({ ...p, source_id: v }))}
                options={sourceList.filter((s) => s.is_active).map((s) => ({ value: s.id, label: s.name }))}
                placeholder="All active sources"
              />
            </FormField>
            <FormField label="Seed text (optional)" hint="Manual intelligence text to inject">
              <FormTextarea
                value={triggerForm.seed_text}
                onChange={(v) => setTriggerForm((p) => ({ ...p, seed_text: v }))}
                placeholder="Paste threat report or IOC list…"
              />
            </FormField>
            <div className="modal-footer">
              <button type="button" className="portal-button portal-button--secondary" onClick={() => setShowTrigger(false)}>
                Cancel
              </button>
              <button type="button" onClick={handleTrigger} className="portal-button portal-button--primary" disabled={submitting}>
                {submitting ? "Queuing…" : "Trigger"}
              </button>
            </div>
          </form>
        </Modal>
      )}

      {/* ── Detail drawer ── */}
      {detail && (
        <Drawer
          title={`${IOC_LABEL[detail.type] || detail.type.toUpperCase()} — Indicator`}
          onClose={() => setDetail(null)}
        >
          <div className="detail-section">
            <div className="ioc-value-display">{detail.value}</div>
            <DetailRow label="Type"       value={<span className="type-badge">{IOC_LABEL[detail.type] || detail.type.toUpperCase()}</span>} />
            <DetailRow label="Source"     value={<StatusPill tone={SOURCE_TONE[detail.source_type] || "neutral"}>{SOURCE_LABEL[detail.source_type] || tc(detail.source_type)}</StatusPill>} />
            <DetailRow label="Severity"   value={<StatusPill tone={severityTone(detail.severity)}>{tc(detail.severity)}</StatusPill>} />
            <DetailRow label="Confidence" value={`${detail.confidence}%`} />
            <DetailRow label="TLP"        value={<span className={`tlp-badge tlp-badge--${detail.tlp}`}>{detail.tlp.toUpperCase()}</span>} />
            <DetailRow label="Active"     value={detail.is_active ? "Yes" : "No"} />
            <DetailRow label="First seen" value={fdt(detail.first_seen_at)} />
            <DetailRow label="Last seen"  value={fdt(detail.last_seen_at)} />
            {detail.description && <div className="detail-description">{detail.description}</div>}
            {detail.enrichment && (
              <div className="detail-json">
                <div className="detail-json__label">Enrichment data</div>
                <pre>{JSON.stringify(detail.enrichment, null, 2)}</pre>
              </div>
            )}
          </div>
        </Drawer>
      )}
    </AdminLayout>
  );
}
