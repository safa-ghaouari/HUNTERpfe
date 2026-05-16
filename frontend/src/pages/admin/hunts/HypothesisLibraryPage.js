import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import { LoadingState, Panel, PortalPageHeader, useToast } from "../../../components/PortalShell";
import { hypotheses } from "../../../services/hypothesisApi";
import { clients as clientsApi } from "../../../services/clientsApi";
import { hunts } from "../../../services/huntsApi";
import { SEVERITY_PALETTE } from "../../../utils/badgeUtils";

// ── Category display labels ───────────────────────────────────────────────
const CATEGORY_LABELS = {
  brute_force:      { label: "Brute Force",         icon: "🔑", color: "#f59e0b" },
  credential_access:{ label: "Credential Access",   icon: "🔓", color: "#ef4444" },
  lateral_movement: { label: "Lateral Movement",    icon: "➡️",  color: "#8b5cf6" },
  persistence:      { label: "Persistence",         icon: "🔒", color: "#6366f1" },
  execution:        { label: "Execution",            icon: "⚡", color: "#f97316" },
  initial_access:   { label: "Initial Access",      icon: "🚪", color: "#ec4899" },
  exfiltration:     { label: "Exfiltration",        icon: "📤", color: "#14b8a6" },
  defense_evasion:  { label: "Defense Evasion",     icon: "🥷", color: "#64748b" },
  discovery:        { label: "Discovery",            icon: "🔍", color: "#0ea5e9" },
  c2:               { label: "Command & Control",   icon: "📡", color: "#dc2626" },
  impact:           { label: "Impact",               icon: "💥", color: "#991b1b" },
};

const SEVERITY_COLOR = SEVERITY_PALETTE;

// ── Hypothesis card ───────────────────────────────────────────────────────
function HypothesisCard({ hyp, selected, onToggle }) {
  const cat = CATEGORY_LABELS[hyp.attack_category] || { label: hyp.attack_category, icon: "🔧", color: "#64748b" };
  const sev = SEVERITY_COLOR[hyp.severity_hint] || SEVERITY_COLOR.info;
  const [hovered, setHovered] = useState(false);

  return (
    <div
      onClick={() => onToggle(hyp.id)}
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      style={{
        background: selected ? cat.color + "10" : "var(--bg-card, var(--surface-1))",
        border: `1.5px solid ${selected ? cat.color : hovered ? cat.color + "88" : "var(--border)"}`,
        borderRadius: 12,
        padding: "1.1rem 1.2rem",
        cursor: "pointer",
        transition: "border-color .15s, box-shadow .15s, background .15s",
        boxShadow: selected
          ? `0 0 0 3px ${cat.color}28, 0 4px 18px ${cat.color}22`
          : hovered ? `0 4px 18px ${cat.color}22` : "none",
        display: "flex",
        flexDirection: "column",
        gap: ".6rem",
        position: "relative",
      }}
    >
      {/* Checkmark */}
      <div style={{
        position: "absolute", top: ".75rem", right: ".75rem",
        width: 20, height: 20, borderRadius: "50%",
        border: `2px solid ${selected ? cat.color : "var(--border)"}`,
        background: selected ? cat.color : "transparent",
        display: "flex", alignItems: "center", justifyContent: "center",
        transition: "all .15s", flexShrink: 0,
      }}>
        {selected && (
          <svg width="11" height="11" viewBox="0 0 12 12" fill="none">
            <path d="M2 6l3 3 5-5" stroke="#fff" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
          </svg>
        )}
      </div>

      {/* Header */}
      <div style={{ display: "flex", alignItems: "flex-start", gap: ".5rem", paddingRight: "1.6rem" }}>
        <div style={{ display: "flex", alignItems: "center", gap: ".45rem" }}>
          <span style={{ fontSize: "1.15rem" }}>{cat.icon}</span>
          <span style={{ fontWeight: 700, fontSize: ".88rem", color: "var(--text-1)", lineHeight: 1.3 }}>
            {hyp.attack_name}
          </span>
        </div>
      </div>

      {/* MITRE badge + severity */}
      <div style={{ display: "flex", gap: ".4rem", flexWrap: "wrap", alignItems: "center" }}>
        <span style={{
          fontSize: ".68rem", fontWeight: 600, padding: ".15rem .45rem",
          borderRadius: 4, background: cat.color + "18", color: cat.color, fontFamily: "monospace",
        }}>
          {hyp.mitre_technique_id}
        </span>
        <span style={{
          fontSize: ".68rem", fontWeight: 700, padding: ".15rem .48rem",
          borderRadius: 999, background: sev.bg, color: sev.text,
          border: `1px solid ${sev.border}`, whiteSpace: "nowrap", letterSpacing: ".02em",
        }}>
          {hyp.severity_hint.toUpperCase()}
        </span>
      </div>

      {/* Description */}
      <div style={{
        fontSize: ".76rem", color: "var(--text-2)", lineHeight: 1.5,
        display: "-webkit-box", WebkitLineClamp: 2, WebkitBoxOrient: "vertical", overflow: "hidden",
      }}>
        {hyp.description}
      </div>

      {/* Observable types */}
      <div style={{ display: "flex", gap: ".3rem", flexWrap: "wrap" }}>
        {hyp.observable_types.map((t) => (
          <span key={t} style={{
            fontSize: ".65rem", fontWeight: 600, padding: ".1rem .35rem",
            borderRadius: 4, background: "var(--surface-2)", color: "var(--text-2)",
            textTransform: "uppercase", letterSpacing: ".04em",
          }}>
            {t}
          </span>
        ))}
      </div>
    </div>
  );
}

// ── Page ──────────────────────────────────────────────────────────────────
export default function HypothesisLibraryPage() {
  const navigate            = useNavigate();
  const toast               = useToast();
  const [allHypotheses, setAllHypotheses] = useState([]);
  const [loading, setLoading]             = useState(true);
  const [filter, setFilter]               = useState("all");
  const [search, setSearch]               = useState("");

  // Multi-select
  const [selected, setSelected]   = useState(new Set());
  const [clientList, setClientList] = useState([]);
  const [clientId, setClientId]   = useState("");
  const [launching, setLaunching] = useState(false);

  useEffect(() => {
    hypotheses.list()
      .then((r) => setAllHypotheses(r.data || []))
      .catch(() => {})
      .finally(() => setLoading(false));
    clientsApi.list()
      .then((r) => setClientList(r.data || []))
      .catch(() => {});
  }, []);

  const categories = ["all", ...Object.keys(CATEGORY_LABELS).filter(
    (k) => allHypotheses.some((h) => h.attack_category === k)
  )];

  const visible = allHypotheses.filter((h) => {
    if (filter !== "all" && h.attack_category !== filter) return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      return (
        h.attack_name.toLowerCase().includes(q) ||
        h.mitre_technique_id.toLowerCase().includes(q) ||
        h.description.toLowerCase().includes(q) ||
        h.search_keywords.some((k) => k.toLowerCase().includes(q))
      );
    }
    return true;
  });

  function toggleSelect(id) {
    setSelected((prev) => {
      const next = new Set(prev);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });
  }

  async function handleLaunch() {
    if (selected.size === 0) return;

    // Single selection → go to create page for full config
    if (selected.size === 1) {
      const hyp = allHypotheses.find((h) => h.id === [...selected][0]);
      navigate(`/admin/hunts/new?hypothesis=${hyp.id}&name=${encodeURIComponent(hyp.attack_name)}`);
      return;
    }

    // Multiple → create directly
    setLaunching(true);
    const selectedHyps = allHypotheses.filter((h) => selected.has(h.id));
    let ok = 0, fail = 0;
    for (const hyp of selectedHyps) {
      try {
        const payload = { type: "full_hunt", hypothesis_id: hyp.id };
        if (clientId) payload.client_id = clientId;
        await hunts.create(payload);
        ok++;
      } catch {
        fail++;
      }
    }
    setLaunching(false);
    setSelected(new Set());
    if (typeof toast === "function") {
      if (fail === 0) toast(`${ok} hunt${ok !== 1 ? "s" : ""} queued.`, "success");
      else toast(`${ok} queued, ${fail} failed.`, fail === ok ? "error" : "warning");
    }
    if (ok > 0) navigate("/admin/hunts");
  }

  const clientOpts = [
    { value: "", label: "No specific client" },
    ...clientList.map((c) => ({ value: c.id, label: c.name })),
  ];

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Hunts"
          title="Hypothesis Library"
          subtitle="Pick one or more attack patterns — the platform fills in the details automatically"
          actions={
            <div style={{ display: "flex", gap: ".6rem" }}>
              <button
                className="portal-button portal-button--secondary"
                onClick={() => navigate("/admin/hunts/new")}
              >
                Manual hunt
              </button>
              <button
                className="portal-button portal-button--secondary"
                onClick={() => navigate("/admin/hunts/hypotheses/new")}
              >
                + New hypothesis
              </button>
              <button
                className="portal-button portal-button--primary"
                onClick={() => navigate("/admin/hunts")}
              >
                All hunts
              </button>
            </div>
          }
        />

        {loading ? (
          <LoadingState />
        ) : (
          <>
            {/* Filter bar */}
            <Panel>
              <div style={{ display: "flex", gap: ".75rem", flexWrap: "wrap", alignItems: "center" }}>
                <input
                  type="text"
                  className="portal-input"
                  placeholder="Search by attack name, MITRE ID, or keyword..."
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  style={{ flex: "1 1 220px", minWidth: 180 }}
                />
                <div style={{ display: "flex", gap: ".4rem", flexWrap: "wrap" }}>
                  {categories.map((cat) => {
                    const def = CATEGORY_LABELS[cat] || {};
                    const active = filter === cat;
                    return (
                      <button
                        key={cat}
                        onClick={() => setFilter(cat)}
                        style={{
                          padding: ".3rem .75rem",
                          borderRadius: 999,
                          border: `1.5px solid ${active ? (def.color || "var(--accent)") : "var(--border)"}`,
                          background: active ? ((def.color || "#6366f1") + "18") : "transparent",
                          color: active ? (def.color || "var(--accent)") : "var(--text-2)",
                          fontWeight: active ? 700 : 500,
                          fontSize: ".78rem",
                          cursor: "pointer",
                          transition: "all .12s",
                        }}
                      >
                        {cat === "all" ? "All patterns" : `${def.icon || ""} ${def.label || cat}`}
                      </button>
                    );
                  })}
                </div>
              </div>
            </Panel>

            {/* Results count */}
            <div style={{ fontSize: ".8rem", color: "var(--text-2)" }}>
              {visible.length} attack pattern{visible.length !== 1 ? "s" : ""} available
              {selected.size > 0 && (
                <span style={{ marginLeft: ".75rem", color: "var(--accent)", fontWeight: 600 }}>
                  — {selected.size} selected
                </span>
              )}
              {selected.size > 0 && (
                <button
                  onClick={() => setSelected(new Set())}
                  style={{
                    marginLeft: ".5rem", fontSize: ".75rem", color: "var(--text-2)",
                    background: "none", border: "none", cursor: "pointer", textDecoration: "underline", padding: 0,
                  }}
                >
                  Clear
                </button>
              )}
            </div>

            {/* Cards grid */}
            {visible.length === 0 ? (
              <div style={{ textAlign: "center", padding: "3rem", color: "var(--text-2)", fontSize: ".9rem" }}>
                No hypotheses match your search.
              </div>
            ) : (
              <div style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fill, minmax(300px, 1fr))",
                gap: ".85rem",
                paddingBottom: selected.size > 0 ? "5.5rem" : 0,
                transition: "padding-bottom .2s",
              }}>
                {visible.map((h) => (
                  <HypothesisCard
                    key={h.id}
                    hyp={h}
                    selected={selected.has(h.id)}
                    onToggle={toggleSelect}
                  />
                ))}
              </div>
            )}
          </>
        )}
      </div>

      {/* ── Sticky launch bar ── */}
      {selected.size > 0 && (
        <div style={{
          position: "fixed", bottom: 0, left: 0, right: 0, zIndex: 100,
          background: "var(--surface-1)",
          borderTop: "1px solid var(--border)",
          boxShadow: "0 -4px 24px rgba(0,0,0,.35)",
          padding: ".85rem 1.5rem",
          display: "flex", alignItems: "center", gap: "1rem", flexWrap: "wrap",
        }}>
          <div style={{ fontWeight: 700, fontSize: ".92rem", color: "var(--text-1)", marginRight: ".25rem" }}>
            {selected.size} pattern{selected.size !== 1 ? "s" : ""} selected
          </div>

          {/* Client picker (only meaningful for multi-launch) */}
          {selected.size > 1 && (
            <select
              value={clientId}
              onChange={(e) => setClientId(e.target.value)}
              className="portal-input"
              style={{ minWidth: 180, maxWidth: 260, padding: ".35rem .6rem", fontSize: ".82rem" }}
            >
              {clientOpts.map((o) => (
                <option key={o.value} value={o.value}>{o.label}</option>
              ))}
            </select>
          )}

          <div style={{ flex: 1 }} />

          <button
            className="portal-button portal-button--secondary"
            onClick={() => setSelected(new Set())}
          >
            Clear selection
          </button>
          <button
            className="portal-button portal-button--primary"
            onClick={handleLaunch}
            disabled={launching}
            style={{ minWidth: 160 }}
          >
            {launching
              ? "Launching…"
              : selected.size === 1
                ? "Configure & launch →"
                : `Launch ${selected.size} hunts →`}
          </button>
        </div>
      )}
    </AdminLayout>
  );
}
