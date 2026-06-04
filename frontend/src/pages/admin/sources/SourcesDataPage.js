import React, { useCallback, useEffect, useMemo, useState } from "react";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DataTable,
  EmptyState,
  ErrorState,
  FilterSelect,
  FormField,
  FormInput,
  FormSelect,
  LoadingState,
  Modal,
  Pagination,
  Panel,
  PortalPageHeader,
  SearchBar,
  useToast,
} from "../../../components/PortalShell";
import { clients, collections, sourceData, sources } from "../../../api";

const PER_PAGE = 25;
const SOURCE_TYPE_OPTS = [
  { value: "rss", label: "RSS / Atom feed" },
  { value: "otx", label: "Threat intelligence API" },
  { value: "abuse_ch", label: "Blocklist / CSV feed" },
  { value: "nvd", label: "Vulnerability (CVE) feed" },
  { value: "secureworks", label: "XDR connector" },
];

function fdt(v) {
  return v ? new Date(v).toLocaleString() : "-";
}

function trunc(v, n = 110) {
  if (!v) return "-";
  return v.length > n ? `${v.slice(0, n - 1)}...` : v;
}

export default function SourcesDataPage() {
  const toast = useToast();

  const [rows, setRows] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [sourceList, setSourceList] = useState([]);
  const [clientList, setClientList] = useState([]);
  const [sourceFilter, setSourceFilter] = useState(null);
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(1);
  const [selectedSourceIds, setSelectedSourceIds] = useState([]);
  const [runningCollection, setRunningCollection] = useState(false);
  const [showAddSource, setShowAddSource] = useState(false);
  const [creating, setCreating] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [sourceForm, setSourceForm] = useState({
    name: "",
    type: "rss",
    url: "",
    polling_interval_minutes: "60",
    is_active: "true",
    client_id: "",
    api_key: "",
  });

  const sourceOptions = useMemo(
    () => sourceList.map((s) => ({ value: s.id, label: s.name })),
    [sourceList]
  );

  const sourceName = useCallback(
    (sourceId) => sourceList.find((s) => s.id === sourceId)?.name || String(sourceId).slice(0, 8),
    [sourceList]
  );

  const loadSources = useCallback(() => {
    sources.list().then((r) => setSourceList(r.data || [])).catch(() => {});
  }, []);

  const load = useCallback(
    (pg = 1) => {
      setLoading(true);
      const params = {
        limit: PER_PAGE,
        offset: (pg - 1) * PER_PAGE,
      };
      if (sourceFilter) params.source_id = sourceFilter;
      if (search.trim()) params.search = search.trim();

      sourceData
        .list(params)
        .then((r) => {
          setRows(r.data?.items || []);
          setTotal(Number(r.data?.total || 0));
          setError("");
        })
        .catch((e) => setError(e.response?.data?.detail || "Failed to load source data"))
        .finally(() => setLoading(false));
    },
    [search, sourceFilter]
  );

  useEffect(() => {
    loadSources();
    clients.list().then((r) => setClientList(r.data || [])).catch(() => {});
  }, [loadSources]);

  useEffect(() => {
    setPage(1);
    load(1);
  }, [load]);

  const onDeleteItem = async (item) => {
    const ok = window.confirm(`Delete item '${item.title}' ?`);
    if (!ok) return;
    try {
      await sourceData.delete(item.id);
      toast("Source data item deleted", "success");
      load(page);
    } catch (e) {
      toast(e.response?.data?.detail || "Failed to delete item", "error");
    }
  };

  const onClearSource = async () => {
    if (!sourceFilter) {
      toast("Select a source first", "warning");
      return;
    }
    const label = sourceName(sourceFilter);
    const ok = window.confirm(`Delete all stored source data for '${label}' ?`);
    if (!ok) return;

    try {
      await sourceData.clearBySource(sourceFilter);
      toast(`Cleared source data for ${label}`, "success");
      load(1);
      setPage(1);
    } catch (e) {
      toast(e.response?.data?.detail || "Failed to clear source data", "error");
    }
  };

  const onCreateSource = async (e) => {
    if (e && typeof e.preventDefault === "function") e.preventDefault();
    if (creating) return;
    const payload = {
      name: sourceForm.name.trim(),
      type: sourceForm.type,
      polling_interval_minutes: Number(sourceForm.polling_interval_minutes || 60),
      is_active: sourceForm.is_active === "true",
    };
    if (sourceForm.url.trim()) payload.url = sourceForm.url.trim();
    if (sourceForm.client_id) payload.client_id = sourceForm.client_id;
    if (sourceForm.api_key.trim()) payload.api_key = sourceForm.api_key.trim();

    if (!payload.name) {
      toast("Source name is required", "warning");
      return;
    }

    setCreating(true);
    try {
      await sources.create(payload);
      toast("Source created", "success");
      setSourceForm({
        name: "",
        type: "rss",
        url: "",
        polling_interval_minutes: "60",
        is_active: "true",
        client_id: "",
        api_key: "",
      });
      setShowAddSource(false);
      loadSources();
    } catch (e2) {
      toast(e2.response?.data?.detail || "Failed to create source", "error");
    } finally {
      setCreating(false);
    }
  };

  const onToggleSource = (sourceId) => {
    setSelectedSourceIds((prev) =>
      prev.includes(sourceId) ? prev.filter((id) => id !== sourceId) : [...prev, sourceId]
    );
  };

  const onSelectAllActiveSources = () => {
    setSelectedSourceIds(sourceList.filter((s) => s.is_active).map((s) => s.id));
  };

  const onRunSelectedSources = async () => {
    if (selectedSourceIds.length === 0) {
      toast("Select at least one source first", "warning");
      return;
    }

    const ok = window.confirm(
      `Queue collection + vectorization for ${selectedSourceIds.length} selected source(s)?`
    );
    if (!ok) return;

    setRunningCollection(true);
    try {
      const results = await Promise.allSettled(
        selectedSourceIds.map((sourceId) => collections.create({ source_id: sourceId }))
      );
      const successCount = results.filter((r) => r.status === "fulfilled").length;
      const failureCount = results.length - successCount;

      if (successCount > 0 && failureCount === 0) {
        toast(
          `Queued ${successCount} collection job(s). Data will be searched, vectorized, and saved with dedup protection.`,
          "success"
        );
      } else if (successCount > 0) {
        toast(`Queued ${successCount} job(s), ${failureCount} failed to queue`, "warning");
      } else {
        toast("Failed to queue collection jobs", "error");
      }
    } catch (e) {
      toast(e.response?.data?.detail || "Failed to queue selected sources", "error");
    } finally {
      setRunningCollection(false);
    }
  };

  const onDeleteSelected = async () => {
    if (deleting) return;
    if (selectedSourceIds.length === 0) {
      toast("Select at least one source first", "warning");
      return;
    }

    const ok = window.confirm(
      `Delete ${selectedSourceIds.length} selected source(s)? This cannot be undone.`
    );
    if (!ok) return;

    setDeleting(true);
    try {
      const results = await Promise.allSettled(
        selectedSourceIds.map((sourceId) => sources.delete(sourceId))
      );
      // A 404 means the source is already gone (e.g. a stale row) — treat that
      // as a success so the list still gets cleaned up.
      const successCount = results.filter(
        (r) => r.status === "fulfilled" || r.reason?.response?.status === 404
      ).length;
      const failureCount = results.length - successCount;

      if (successCount > 0 && failureCount === 0) {
        toast(`Deleted ${successCount} source(s)`, "success");
      } else if (successCount > 0) {
        toast(`Deleted ${successCount} source(s), ${failureCount} failed`, "warning");
      } else {
        toast("Failed to delete selected sources", "error");
      }
      setSelectedSourceIds([]);
      loadSources();
    } catch (e) {
      toast(e.response?.data?.detail || "Failed to delete selected sources", "error");
    } finally {
      setDeleting(false);
    }
  };

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Intelligence"
          title="Sources Data"
          subtitle="Manage extracted source items stored in source_data."
        />

        <Panel
          title={`Source Management · ${sourceList.length}`}
          subtitle="Review configured sources and add new ones from the modal."
          actions={
            <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
              <button className="portal-button portal-button--secondary" onClick={onSelectAllActiveSources}>
                Select All Active
              </button>
              <button
                className="portal-button portal-button--secondary"
                onClick={() => setSelectedSourceIds([])}
                disabled={selectedSourceIds.length === 0}
              >
                Clear Selection
              </button>
              <button
                className="portal-button portal-button--primary"
                onClick={onRunSelectedSources}
                disabled={runningCollection}
              >
                {runningCollection
                  ? "Queuing..."
                  : `Search + Vectorize Selected (${selectedSourceIds.length})`}
              </button>
              <button
                className="portal-button portal-button--danger"
                onClick={onDeleteSelected}
                disabled={deleting || selectedSourceIds.length === 0}
              >
                {deleting ? "Deleting..." : `Delete Selected (${selectedSourceIds.length})`}
              </button>
              <button className="portal-button portal-button--primary" onClick={() => setShowAddSource(true)}>
                + Add Source
              </button>
            </div>
          }
        >
          {sourceList.length === 0 ? (
            <EmptyState label="No sources configured yet." />
          ) : (
            <DataTable
              rowKey="id"
              rows={sourceList}
              columns={[
                {
                  key: "__selected",
                  label: "",
                  render: (_, row) => (
                    <input
                      type="checkbox"
                      checked={selectedSourceIds.includes(row.id)}
                      onChange={() => onToggleSource(row.id)}
                      aria-label={`Select source ${row.name}`}
                    />
                  ),
                },
                { key: "name", label: "Name" },
                { key: "type", label: "Type" },
                {
                  key: "url",
                  label: "URL",
                  render: (v) => (v ? trunc(v, 70) : "-"),
                },
                {
                  key: "polling_interval_minutes",
                  label: "Interval",
                  render: (v) => `${v || "-"} min`,
                },
                {
                  key: "is_active",
                  label: "Active",
                  render: (v) => (v ? "Yes" : "No"),
                },
                {
                  key: "client_id",
                  label: "Client Scope",
                  render: (v) => clientList.find((c) => c.id === v)?.name || "Platform-wide",
                },
              ]}
            />
          )}
        </Panel>

        {showAddSource ? (
          <Modal title="Add Source" subtitle="Create a source configuration" onClose={() => setShowAddSource(false)} size="lg">
            <form onSubmit={onCreateSource}>
              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "repeat(2, minmax(220px, 1fr))",
                  gap: "0.8rem",
                  alignItems: "end",
                }}
              >
                <FormField label="Name" required>
                  <FormInput
                    value={sourceForm.name}
                    onChange={(v) => setSourceForm((p) => ({ ...p, name: v }))}
                    placeholder="e.g. CERT-FR Feed"
                  />
                </FormField>

                <FormField label="Type" required>
                  <FormSelect
                    value={sourceForm.type}
                    onChange={(v) => setSourceForm((p) => ({ ...p, type: v }))}
                    options={SOURCE_TYPE_OPTS}
                  />
                </FormField>

                <FormField label="Polling interval (minutes)" required>
                  <FormInput
                    type="number"
                    value={sourceForm.polling_interval_minutes}
                    onChange={(v) => setSourceForm((p) => ({ ...p, polling_interval_minutes: v }))}
                    placeholder="60"
                  />
                </FormField>

                <FormField label="URL">
                  <FormInput
                    value={sourceForm.url}
                    onChange={(v) => setSourceForm((p) => ({ ...p, url: v }))}
                    placeholder="https://..."
                  />
                </FormField>

                <FormField label="Active">
                  <FormSelect
                    value={sourceForm.is_active}
                    onChange={(v) => setSourceForm((p) => ({ ...p, is_active: v || "true" }))}
                    options={[
                      { value: "true", label: "Yes" },
                      { value: "false", label: "No" },
                    ]}
                  />
                </FormField>

                <FormField label="Client scope (optional)">
                  <FormSelect
                    value={sourceForm.client_id}
                    onChange={(v) => setSourceForm((p) => ({ ...p, client_id: v }))}
                    options={clientList.map((c) => ({ value: c.id, label: c.name }))}
                    placeholder="Platform-wide"
                  />
                </FormField>

                <FormField
                  label="API key (optional)"
                  hint="Required for sources like Abuse.ch and Secureworks."
                >
                  <FormInput
                    value={sourceForm.api_key}
                    onChange={(v) => setSourceForm((p) => ({ ...p, api_key: v }))}
                    placeholder="Paste API key"
                  />
                </FormField>
              </div>

              <div className="modal-footer" style={{ marginTop: "1rem" }}>
                <button
                  type="button"
                  className="portal-button portal-button--secondary"
                  onClick={() => setShowAddSource(false)}
                  disabled={creating}
                >
                  Cancel
                </button>
                <button className="portal-button portal-button--primary" type="button" onClick={onCreateSource} disabled={creating}>
                  {creating ? "Creating..." : "Create Source"}
                </button>
              </div>
            </form>
          </Modal>
        ) : null}

        <Panel
          title={`Stored Source Items · ${total}`}
          actions={
            <div className="panel-actions-row">
              <SearchBar
                value={search}
                onChange={(v) => {
                  setSearch(v);
                  setPage(1);
                }}
                placeholder="Search title, link, or description..."
              />
              <FilterSelect
                value={sourceFilter}
                onChange={(v) => {
                  setSourceFilter(v);
                  setPage(1);
                }}
                options={sourceOptions}
                placeholder="All sources"
              />
              <button className="portal-button portal-button--secondary" onClick={() => load(page)}>
                Refresh
              </button>
              <button className="portal-button portal-button--danger" onClick={onClearSource}>
                Clear Source
              </button>
            </div>
          }
        >
          {loading ? (
            <LoadingState />
          ) : error ? (
            <ErrorState label="Could not load source data." detail={error} onRetry={() => load(page)} />
          ) : rows.length === 0 ? (
            <EmptyState label="No source data found for the current filters." />
          ) : (
            <>
              <DataTable
                rowKey="id"
                rows={rows}
                columns={[
                  {
                    key: "source_id",
                    label: "Source",
                    render: (v) => sourceName(v),
                  },
                  {
                    key: "title",
                    label: "Title",
                    render: (v) => trunc(v, 80),
                  },
                  {
                    key: "link",
                    label: "Link",
                    render: (v) => (
                      <a href={v} target="_blank" rel="noreferrer" title={v}>
                        {trunc(v, 60)}
                      </a>
                    ),
                  },
                  {
                    key: "pub_date",
                    label: "Published",
                    render: (v) => v || "-",
                  },
                  {
                    key: "description",
                    label: "Description",
                    render: (v) => trunc(v, 95),
                  },
                  {
                    key: "fetched_at",
                    label: "Fetched",
                    render: fdt,
                  },
                  {
                    key: "__actions",
                    label: "",
                    render: (_, row) => (
                      <button
                        className="portal-button portal-button--danger portal-button--sm"
                        onClick={() => onDeleteItem(row)}
                      >
                        Delete
                      </button>
                    ),
                  },
                ]}
              />

              <Pagination
                total={total}
                page={page}
                perPage={PER_PAGE}
                onChange={(p) => {
                  setPage(p);
                  load(p);
                }}
              />
            </>
          )}
        </Panel>
      </div>
    </AdminLayout>
  );
}
