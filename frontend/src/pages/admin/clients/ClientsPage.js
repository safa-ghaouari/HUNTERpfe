import React, { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  ActionMenu, DataTable, EmptyState, ErrorState, FilterSelect,
  LoadingState, Panel, PortalPageHeader, SearchBar, StatusPill,
} from "../../../components/PortalShell";
import { clients } from "../../../services/clientsApi";

function tc(v) {
  return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}
function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

const STATUS_OPTS = [
  { value: "active",   label: "Active" },
  { value: "inactive", label: "Inactive" },
];

export default function ClientsPage() {
  const navigate = useNavigate();

  const [data, setData]               = useState([]);
  const [loading, setLoading]         = useState(true);
  const [error, setError]             = useState("");
  const [search, setSearch]           = useState("");
  const [statusFilter, setStatusFilter] = useState(null);

  const load = useCallback(() => {
    setLoading(true);
    clients.list()
      .then((r) => { setData(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load clients."))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => { load(); }, [load]);

  const filtered = data.filter((c) => {
    if (search && !c.name.toLowerCase().includes(search.toLowerCase())) return false;
    if (statusFilter === "active" && !c.is_active) return false;
    if (statusFilter === "inactive" && c.is_active) return false;
    return true;
  });

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Admin"
          title="Clients"
          subtitle="Registered tenants and their environments."
          actions={
            <>
              <button
                className="portal-button portal-button--primary"
                onClick={() => navigate("/admin/clients/new")}
              >
                + Add client
              </button>
              <button
                className="portal-button portal-button--secondary"
                onClick={load}
                disabled={loading}
              >
                {loading ? "…" : "Refresh"}
              </button>
            </>
          }
        />

        <Panel
          title={loading ? "Loading…" : `${filtered.length} client${filtered.length !== 1 ? "s" : ""}`}
          actions={
            <div className="panel-actions-row">
              <SearchBar value={search} onChange={setSearch} placeholder="Search clients…" />
              <FilterSelect
                value={statusFilter}
                onChange={setStatusFilter}
                options={STATUS_OPTS}
                placeholder="All statuses"
              />
            </div>
          }
        >
          {loading ? <LoadingState /> :
           error   ? <ErrorState label="Could not load clients." detail={error} onRetry={load} /> :
           filtered.length === 0 ? (
             <EmptyState
               label={data.length === 0 ? "No clients yet." : "No clients match your filters."}
               detail={data.length === 0 ? "Add the first client to get started." : undefined}
             />
           ) : (
            <DataTable
              rowKey="id"
              rows={filtered}
              onRowClick={(row) => navigate(`/admin/clients/${row.id}`)}
              columns={[
                {
                  key: "name",
                  label: "Name",
                  render: (v, row) => (
                    <button
                      className="portal-button portal-button--secondary portal-button--sm"
                      style={{ fontWeight: 600 }}
                      onClick={(e) => { e.stopPropagation(); navigate(`/admin/clients/${row.id}`); }}
                    >
                      {v}
                    </button>
                  ),
                },
                {
                  key: "connection_type",
                  label: "Connection",
                  render: (v) => v ? tc(v) : "—",
                },
                {
                  key: "vpn_ip",
                  label: "VPN IP",
                  render: (v) => v ? <code style={{ fontSize: ".78rem" }}>{v}</code> : "—",
                },
                {
                  key: "is_active",
                  label: "Status",
                  render: (v) => (
                    <StatusPill tone={v ? "success" : "neutral"}>
                      {v ? "Active" : "Inactive"}
                    </StatusPill>
                  ),
                },
                { key: "created_at", label: "Created", render: fdt },
                {
                  key: "_actions",
                  label: "",
                  render: (_, row) => (
                    <ActionMenu
                      actions={[
                        { label: "View",  onClick: () => navigate(`/admin/clients/${row.id}`) },
                        { label: "Edit",  onClick: () => navigate(`/admin/clients/${row.id}/edit`) },
                        "divider",
                        {
                          label: "Add Environment",
                          onClick: () => navigate(`/admin/clients/${row.id}?tab=environments`),
                        },
                      ]}
                    />
                  ),
                },
              ]}
            />
          )}
        </Panel>
      </div>
    </AdminLayout>
  );
}
