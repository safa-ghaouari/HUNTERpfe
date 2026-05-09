import React, { useCallback, useEffect, useState } from "react";
import ClientLayout from "../../components/layouts/ClientLayout";
import {
  DataTable, EmptyState, ErrorState, LoadingState,
  Panel, PortalPageHeader, SearchBar, StatusPill,
} from "../../components/PortalShell";
import { assets } from "../../services/assetsApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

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
      (a.ip        || "").toLowerCase().includes(q) ||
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
                 { key: "hostname",   label: "Hostname",  render: (v) => v || "—" },
                 { key: "ip",         label: "IP",        render: (v) => v || "—" },
                 { key: "asset_type", label: "Type",      render: (v) => v || "—" },
                 { key: "os",         label: "OS",        render: (v) => v || "—" },
                 {
                   key: "risk_score",
                   label: "Risk score",
                   render: (v) => v != null
                     ? <StatusPill tone={v >= 70 ? "critical" : v >= 40 ? "warning" : "success"}>{v}</StatusPill>
                     : "—",
                 },
                 { key: "updated_at", label: "Last seen",  render: fdt },
               ]}
             />
           </Panel>
         )}
      </div>
    </ClientLayout>
  );
}
