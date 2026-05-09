import React, { useState } from "react";
import { Modal } from "../PortalShell";

const SECRET_KEY = /password|secret|token|key|credential|auth|bearer|apikey|private/i;

function sanitize(obj) {
  if (!obj || typeof obj !== "object") return obj;
  if (Array.isArray(obj)) return obj.map(sanitize);
  return Object.fromEntries(
    Object.entries(obj).map(([k, v]) => [k, SECRET_KEY.test(k) ? "[redacted]" : sanitize(v)])
  );
}

function fdt(v) { return v ? new Date(v).toLocaleString() : "—"; }
function tc(v) {
  return String(v || "").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

function DetailLine({ label, value }) {
  if (value == null || value === "") return null;
  return (
    <div style={{ display: "flex", gap: ".5rem", marginBottom: ".35rem" }}>
      <span style={{ fontSize: ".8rem", color: "var(--text-2)", minWidth: "130px", flexShrink: 0 }}>{label}</span>
      <span style={{ fontSize: ".88rem" }}>{String(value)}</span>
    </div>
  );
}

export default function AuditDetailsModal({ entry, onClose }) {
  const [showRaw, setShowRaw] = useState(false);
  if (!entry) return null;

  const safeDetails = sanitize(entry.details || entry.metadata || {});
  const hasDetails = Object.keys(safeDetails).length > 0;

  return (
    <Modal title="Audit log entry" onClose={onClose}>
      <div style={{ marginBottom: "1rem" }}>
        <DetailLine label="Timestamp"     value={fdt(entry.created_at || entry.timestamp)} />
        <DetailLine label="Action"        value={entry.action || entry.event_type} />
        <DetailLine label="Actor"         value={entry.actor || entry.user_id} />
        <DetailLine label="Actor role"    value={tc(entry.actor_role || entry.role)} />
        <DetailLine label="Resource type" value={tc(entry.resource_type)} />
        <DetailLine label="Resource ID"   value={entry.resource_id} />
        <DetailLine label="Client"        value={entry.client_id} />
        <DetailLine label="Status"        value={tc(entry.status || entry.outcome)} />
        <DetailLine label="IP address"    value={entry.ip_address} />
      </div>

      {hasDetails && (
        <div>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: ".4rem" }}>
            <div style={{ fontSize: ".78rem", fontWeight: 700, textTransform: "uppercase", color: "var(--text-2)" }}>
              Details (sanitized)
            </div>
            <button
              className="portal-button portal-button--secondary portal-button--sm"
              onClick={() => setShowRaw((s) => !s)}
            >
              {showRaw ? "Collapse" : "Expand"}
            </button>
          </div>
          {showRaw && (
            <pre style={{
              margin: 0, padding: ".75rem", background: "var(--surface-2)", borderRadius: ".4rem",
              fontSize: ".8rem", overflowX: "auto", whiteSpace: "pre-wrap", wordBreak: "break-all",
              maxHeight: "320px", overflow: "auto",
            }}>
              {JSON.stringify(safeDetails, null, 2)}
            </pre>
          )}
          {!showRaw && (
            <div style={{ color: "var(--text-2)", fontSize: ".82rem" }}>
              {Object.keys(safeDetails).length} field{Object.keys(safeDetails).length !== 1 ? "s" : ""}. Click Expand to view.
            </div>
          )}
        </div>
      )}
    </Modal>
  );
}
