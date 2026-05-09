import React, { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  DataTable, EmptyState, ErrorState, FilterSelect, LoadingState,
  Modal, Panel, PortalPageHeader, SearchBar, StatusPill,
} from "../../../components/PortalShell";
import { sigma } from "../../../services/sigmaApi";

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }

const SECRET_KEY = /password|secret|token|key|credential|auth|bearer|apikey/i;

function sanitize(obj) {
  if (!obj || typeof obj !== "object") return obj;
  if (Array.isArray(obj)) return obj.map(sanitize);
  return Object.fromEntries(
    Object.entries(obj).map(([k, v]) => [k, SECRET_KEY.test(k) ? "[redacted]" : sanitize(v)])
  );
}

const LEVEL_OPTS = [
  { value: "",         label: "All levels" },
  { value: "critical", label: "Critical" },
  { value: "high",     label: "High" },
  { value: "medium",   label: "Medium" },
  { value: "low",      label: "Low" },
];

const LEVEL_TONE = { critical: "critical", high: "warning", medium: "info", low: "success" };

function HitDetailModal({ hit, onClose }) {
  if (!hit) return null;
  const safe = sanitize(hit.hit_document || hit.evidence || {});

  return (
    <Modal title="Match detail" onClose={onClose}>
      <div style={{ marginBottom: ".75rem" }}>
        <div style={{ fontSize: ".78rem", fontWeight: 700, textTransform: "uppercase", color: "var(--text-2)", marginBottom: ".3rem" }}>
          Rule
        </div>
        <div style={{ fontSize: ".9rem" }}>{hit.rule_title || hit.rule_id || "—"}</div>
      </div>
      <div style={{ marginBottom: ".75rem" }}>
        <div style={{ fontSize: ".78rem", fontWeight: 700, textTransform: "uppercase", color: "var(--text-2)", marginBottom: ".3rem" }}>
          Matched at
        </div>
        <div style={{ fontSize: ".9rem" }}>{fdt(hit.created_at)}</div>
      </div>
      <div>
        <div style={{ fontSize: ".78rem", fontWeight: 700, textTransform: "uppercase", color: "var(--text-2)", marginBottom: ".4rem" }}>
          Event data (sanitized)
        </div>
        <pre style={{
          margin: 0, padding: ".75rem", background: "var(--surface-2)",
          borderRadius: ".4rem", fontSize: ".8rem", overflowX: "auto",
          whiteSpace: "pre-wrap", wordBreak: "break-all", maxHeight: "360px", overflow: "auto",
        }}>
          {JSON.stringify(safe, null, 2)}
        </pre>
      </div>
    </Modal>
  );
}

export default function SigmaResultsPage() {
  const navigate = useNavigate();
  const [data, setData]       = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState("");
  const [search, setSearch]   = useState("");
  const [level,  setLevel]    = useState("");
  const [selected, setSelected] = useState(null);

  const load = useCallback(() => {
    setLoading(true);
    const params = {};
    if (level) params.level = level;
    sigma.listResults(params)
      .then((r) => { setData(r.data || []); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load results."))
      .finally(() => setLoading(false));
  }, [level]);

  useEffect(() => { load(); }, [load]);

  const filtered = data.filter((r) => {
    if (!search) return true;
    const q = search.toLowerCase();
    return (
      (r.rule_title || "").toLowerCase().includes(q) ||
      (r.rule_id    || "").toLowerCase().includes(q) ||
      (r.client_id  || "").toLowerCase().includes(q)
    );
  });

  return (
    <AdminLayout>
      <HitDetailModal hit={selected} onClose={() => setSelected(null)} />

      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Detection"
          title="Sigma Matches"
          subtitle={`${data.length} match${data.length !== 1 ? "es" : ""}`}
          actions={
            <div style={{ display: "flex", gap: ".5rem" }}>
              <button className="portal-button portal-button--secondary" onClick={() => navigate("/admin/sigma/executions")}>
                Executions →
              </button>
              <button className="portal-button portal-button--secondary" onClick={() => navigate("/admin/sigma/rules")}>
                Rules →
              </button>
            </div>
          }
        />

        <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", marginBottom: ".5rem" }}>
          <SearchBar value={search} onChange={setSearch} placeholder="Search rule, client…" />
          <FilterSelect value={level} onChange={setLevel} options={LEVEL_OPTS} placeholder="Level" />
          <button className="portal-button portal-button--secondary portal-button--sm" onClick={load}>
            Refresh
          </button>
        </div>

        {loading ? <LoadingState /> :
         error   ? <ErrorState label="Could not load matches." detail={error} onRetry={load} /> :
         filtered.length === 0 ? (
           <EmptyState
             label="No matches found."
             detail={data.length === 0 ? "No Sigma rules have matched events yet." : "Try clearing filters."}
           />
         ) : (
           <Panel>
             <DataTable
               rowKey="id"
               rows={filtered}
               columns={[
                 { key: "rule_title",  label: "Rule",       render: (v, row) => v || row.rule_id || "—" },
                 {
                   key: "level",
                   label: "Level",
                   render: (v) => v
                     ? <StatusPill tone={LEVEL_TONE[v] || "neutral"}>{v}</StatusPill>
                     : "—",
                 },
                 { key: "client_id",   label: "Client",     render: (v) => v ? v.slice(0, 8) + "…" : "—" },
                 { key: "asset_id",    label: "Asset",      render: (v) => v ? v.slice(0, 8) + "…" : "—" },
                 { key: "created_at",  label: "Matched at", render: fdt },
                 {
                   key: "id",
                   label: "Evidence",
                   render: (_, row) => (
                     <button
                       className="portal-button portal-button--secondary portal-button--sm"
                       onClick={(e) => { e.stopPropagation(); setSelected(row); }}
                     >
                       View
                     </button>
                   ),
                 },
               ]}
             />
           </Panel>
         )}
      </div>
    </AdminLayout>
  );
}
