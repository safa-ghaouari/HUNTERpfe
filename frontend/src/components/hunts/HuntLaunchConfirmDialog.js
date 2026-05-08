import React from "react";
import { Modal } from "../PortalShell";
import ResourceWeightBadge from "./ResourceWeightBadge";

export default function HuntLaunchConfirmDialog({ preflight, plan, onConfirm, onCancel, running }) {
  const isDegraded = preflight?.status === "degraded";
  const weight     = plan?.estimated_weight;
  const isHeavy    = weight === "heavy" || weight === "very_heavy";

  return (
    <Modal title="Re-run hunt?" onClose={onCancel} size="md">
      {isDegraded && (
        <div style={{ background: "rgba(234,179,8,.1)", border: "1px solid rgba(234,179,8,.3)", borderRadius: ".4rem", padding: ".75rem 1rem", marginBottom: ".75rem" }}>
          <div style={{ fontWeight: 700, color: "#d97706", marginBottom: ".35rem" }}>⚠ Degraded preflight</div>
          <p style={{ margin: 0, fontSize: ".9rem" }}>
            Some optional features are unavailable. The hunt will run with reduced capabilities.
          </p>
          {preflight.warnings?.length > 0 && (
            <ul style={{ margin: ".5rem 0 0", paddingLeft: "1.2rem" }}>
              {preflight.warnings.map((w, i) => (
                <li key={i} style={{ fontSize: ".85rem", color: "#d97706" }}>{w}</li>
              ))}
            </ul>
          )}
        </div>
      )}

      {isHeavy && (
        <div style={{ background: "rgba(239,68,68,.08)", border: "1px solid rgba(239,68,68,.25)", borderRadius: ".4rem", padding: ".75rem 1rem", marginBottom: ".75rem" }}>
          <div style={{ fontWeight: 700, color: "#dc2626", marginBottom: ".35rem", display: "flex", gap: ".5rem", alignItems: "center" }}>
            Resource warning <ResourceWeightBadge weight={weight} />
          </div>
          <p style={{ margin: 0, fontSize: ".9rem" }}>
            This hunt requires significant resources. Ensure the required Compose profiles are running on the host before launching.
          </p>
          {plan.required_profiles?.length > 0 && (
            <p style={{ margin: ".4rem 0 0", fontSize: ".85rem", color: "var(--text-2)" }}>
              Required profiles: <strong>{plan.required_profiles.join(", ")}</strong>
            </p>
          )}
        </div>
      )}

      {!isDegraded && !isHeavy && (
        <p style={{ margin: "0 0 1rem", fontSize: ".95rem" }}>
          This will re-launch the hunt. Proceed?
        </p>
      )}

      <div className="modal-footer">
        <button
          className="portal-button portal-button--secondary"
          onClick={onCancel}
          disabled={running}
        >
          Cancel
        </button>
        <button
          className="portal-button portal-button--primary"
          onClick={onConfirm}
          disabled={running}
        >
          {running ? "Launching…" : "Launch hunt"}
        </button>
      </div>
    </Modal>
  );
}
