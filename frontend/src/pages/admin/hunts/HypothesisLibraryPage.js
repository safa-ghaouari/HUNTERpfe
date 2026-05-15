import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import { LoadingState, Panel, PortalPageHeader } from "../../../components/PortalShell";
import { hypotheses } from "../../../services/hypothesisApi";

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

const SEVERITY_COLOR = {
  critical: { bg: "#fee2e2", text: "#7f1d1d", dot: "#ef4444" },
  high:     { bg: "#fef3c7", text: "#92400e", dot: "#f59e0b" },
  medium:   { bg: "#dbeafe", text: "#1e3a5f", dot: "#3b82f6" },
  low:      { bg: "#d1fae5", text: "#065f46", dot: "#10b981" },
};

// ── Hypothesis card ───────────────────────────────────────────────────────
function HypothesisCard({ hyp, onSelect }) {
  const cat = CATEGORY_LABELS[hyp.attack_category] || { label: hyp.attack_category, icon: "🔧", color: "#64748b" };
  const sev = SEVERITY_COLOR[hyp.severity_hint] || SEVERITY_COLOR.medium;
  const [hovered, setHovered] = useState(false);

  return (
    <div
      onClick={() => onSelect(hyp)}
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      style={{
        background: "var(--bg-card, var(--surface-1))",
        border: `1.5px solid ${hovered ? cat.color + "88" : "var(--border)"}`,
        borderRadius: 12,
        padding: "1.1rem 1.2rem",
        cursor: "pointer",
        transition: "border-color .15s, box-shadow .15s",
        boxShadow: hovered ? `0 4px 18px ${cat.color}22` : "none",
        display: "flex",
        flexDirection: "column",
        gap: ".6rem",
      }}
    >
      {/* Header */}
      <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", gap: ".5rem" }}>
        <div style={{ display: "flex", alignItems: "center", gap: ".45rem" }}>
          <span style={{ fontSize: "1.15rem" }}>{cat.icon}</span>
          <span style={{ fontWeight: 700, fontSize: ".88rem", color: "var(--text-1)", lineHeight: 1.3 }}>
            {hyp.attack_name}
          </span>
        </div>
        <span style={{
          fontSize: ".68rem", fontWeight: 700, padding: ".15rem .45rem",
          borderRadius: 999, background: sev.bg, color: sev.text, whiteSpace: "nowrap", flexShrink: 0,
        }}>
          {hyp.severity_hint.toUpperCase()}
        </span>
      </div>

      {/* MITRE badge */}
      <div style={{ display: "flex", gap: ".4rem", flexWrap: "wrap" }}>
        <span style={{
          fontSize: ".68rem", fontWeight: 600, padding: ".15rem .45rem",
          borderRadius: 4, background: cat.color + "18", color: cat.color, fontFamily: "monospace",
        }}>
          {hyp.mitre_technique_id}
        </span>
        <span style={{
          fontSize: ".68rem", color: "var(--text-2)", padding: ".15rem .45rem",
          borderRadius: 4, background: "var(--surface-2)",
        }}>
          {cat.label}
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
  const navigate = useNavigate();
  const [allHypotheses, setAllHypotheses] = useState([]);
  const [loading, setLoading]             = useState(true);
  const [filter, setFilter]               = useState("all");
  const [search, setSearch]               = useState("");

  useEffect(() => {
    hypotheses.list()
      .then((r) => setAllHypotheses(r.data || []))
      .catch(() => {})
      .finally(() => setLoading(false));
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

  function handleSelect(hyp) {
    // Navigate to hunt creation with hypothesis pre-selected
    navigate(`/admin/hunts/new?hypothesis=${hyp.id}&name=${encodeURIComponent(hyp.attack_name)}`);
  }

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Hunts"
          title="Hypothesis Library"
          subtitle="Pick an attack pattern — the platform fills in the details automatically"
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
                  placeholder="Search by name, MITRE ID, or keyword…"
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
                        {cat === "all" ? "All" : `${def.icon || ""} ${def.label || cat}`}
                      </button>
                    );
                  })}
                </div>
              </div>
            </Panel>

            {/* Results count */}
            <div style={{ fontSize: ".8rem", color: "var(--text-2)" }}>
              {visible.length} pattern{visible.length !== 1 ? "s" : ""} available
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
              }}>
                {visible.map((h) => (
                  <HypothesisCard key={h.id} hyp={h} onSelect={handleSelect} />
                ))}
              </div>
            )}
          </>
        )}
      </div>
    </AdminLayout>
  );
}
