import React, { useCallback, useEffect, useState } from "react";
import ClientLayout from "../../components/layouts/ClientLayout";
import {
  DataTable, EmptyState, ErrorState, LoadingState,
  Panel, PortalPageHeader, SearchBar, StatusPill,
} from "../../components/PortalShell";
import { assets } from "../../api/assetsApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }
function tc(v) { return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase()); }
function criticalityTone(v) {
  return { critical: "critical", high: "warning", medium: "info", low: "success" }[v] || "neutral";
}
function assetLabel(asset) {
  return (
    asset.hostname ||
    asset.ip_address ||
    asset.asset_id ||
    asset.mac_address ||
    (asset.id ? `Asset ${String(asset.id).slice(0, 8)}` : "—")
  );
}
function lastSeen(asset) {
  return asset.last_seen || asset.discovered_at || asset.created_at;
}

export default function ClientAssetsPage() {
  const [data, setData]       = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [search, setSearch]   = useState("");
  const [unavailable, setUnavailable] = useState(false);

  const load = useCallback(() => {
    setLoading(true);
    assets.clientList()
      .then((r) => { setData(r.data || []); setError(""); setUnavailable(false); })
      .catch((e) => {
        if (e.response?.status === 404 || e.response?.status === 405) {
          setUnavailable(true);
        } else {
          setError(e.response?.data?.detail || "Failed to load assets.");
        }
      })
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => { load(); }, [load]);

  if (!loading && unavailable) {
    return (
      <ClientLayout>
        <div className="portal-page-grid">
          <PortalPageHeader eyebrow="Security" title="Assets" />
          <Panel>
            <EmptyState
              label="Asset inventory not yet available."
              detail="Your asset inventory will appear here once your SOC team completes asset discovery and mapping."
            />
          </Panel>
        </div>
      </ClientLayout>
    );
  }

  const filtered = data.filter((a) => {
    if (!search) return true;
    const q = search.toLowerCase();
    return (
      (a.hostname  || "").toLowerCase().includes(q) ||
      (a.ip_address || "").toLowerCase().includes(q) ||
      (a.asset_id || "").toLowerCase().includes(q) ||
      (a.mac_address || "").toLowerCase().includes(q) ||
      (a.asset_type || "").toLowerCase().includes(q)
    );
  });

  return (
    <ClientLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Security"
          title="Assets"
          subtitle={`${data.length} asset${data.length !== 1 ? "s" : ""}`}
        />

        <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
          <SearchBar value={search} onChange={setSearch} placeholder="Search hostname, IP, type…" />
          <button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>
            Refresh
          </button>
        </div>

        {loading ? <LoadingState /> :
         error   ? <ErrorState label="Could not load assets." detail={error} onRetry={load} /> :
         filtered.length === 0 ? (
           <EmptyState label="No assets found." detail={data.length === 0 ? "No assets have been discovered yet." : "Try clearing search."} />
         ) : (
           <Panel>
             <DataTable
               rowKey="id"
               rows={filtered}
               columns={[
                 { key: "hostname",    label: "Asset",       render: (_, row) => assetLabel(row) },
                 { key: "ip_address",  label: "IP",          render: (v) => v || "—" },
                 { key: "asset_type",  label: "Type",        render: (v) => tc(v) },
                 { key: "os",          label: "OS",          render: (v) => v || "—" },
                 { key: "criticality", label: "Criticality", render: (v) => <StatusPill tone={criticalityTone(v)}>{tc(v)}</StatusPill> },
                 { key: "last_seen",   label: "Last seen",   render: (_, row) => fdt(lastSeen(row)) },
               ]}
             />
           </Panel>
         )}
      </div>
    </ClientLayout>
  );
}
