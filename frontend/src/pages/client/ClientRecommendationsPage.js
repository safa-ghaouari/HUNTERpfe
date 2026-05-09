import React, { useCallback, useEffect, useState } from "react";
import ClientLayout from "../../components/layouts/ClientLayout";
import {
  EmptyState, ErrorState, LoadingState, Panel, PortalPageHeader, SearchBar,
} from "../../components/PortalShell";
import AlertSeverityBadge from "../../components/alerts/AlertSeverityBadge";
import { alerts } from "../../services/alertsApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

export default function ClientRecommendationsPage() {
  const [alertData, setAlertData] = useState([]);
  const [loading,   setLoading]   = useState(true);
  const [error,     setError]     = useState("");
  const [search,    setSearch]    = useState("");

  const load = useCallback(() => {
    setLoading(true);
    alerts.clientList()
      .then((r) => { setAlertData(r.data || []); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load recommendations."))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => { load(); }, [load]);

  const recommendations = alertData
    .filter((a) => a.recommended_action)
    .map((a) => ({
      id:         a.id,
      alert:      a.title || "Alert",
      action:     a.recommended_action,
      severity:   a.severity,
      created_at: a.created_at,
    }));

  const filtered = recommendations.filter((r) => {
    if (!search) return true;
    const q = search.toLowerCase();
    return r.action.toLowerCase().includes(q) || r.alert.toLowerCase().includes(q);
  });

  return (
    <ClientLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Security"
          title="Recommendations"
          subtitle={`${recommendations.length} active recommendation${recommendations.length !== 1 ? "s" : ""}`}
        />

        <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
          <SearchBar value={search} onChange={setSearch} placeholder="Search recommendations…" />
          <button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>
            Refresh
          </button>
        </div>

        {loading ? <LoadingState /> :
         error   ? <ErrorState label="Could not load recommendations." detail={error} onRetry={load} /> :
         filtered.length === 0 ? (
           <EmptyState
             label="No recommendations."
             detail="Recommended actions from your security alerts will appear here."
           />
         ) : (
           <div style={{ display: "flex", flexDirection: "column", gap: ".6rem" }}>
             {filtered.map((r, i) => (
               <Panel key={r.id || i}>
                 <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: ".5rem", marginBottom: ".5rem" }}>
                   <div>
                     <div style={{ fontSize: ".78rem", color: "var(--text-2)", marginBottom: ".2rem" }}>{r.alert}</div>
                     <AlertSeverityBadge severity={r.severity} />
                   </div>
                   <span style={{ fontSize: ".78rem", color: "var(--text-2)" }}>{fdt(r.created_at)}</span>
                 </div>
                 <p style={{ margin: 0, fontSize: ".9rem", lineHeight: 1.6 }}>{r.action}</p>
               </Panel>
             ))}
           </div>
         )}
      </div>
    </ClientLayout>
  );
}
