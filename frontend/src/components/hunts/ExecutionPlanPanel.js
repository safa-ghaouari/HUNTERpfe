import React from "react";
import { Panel, StatusPill } from "../PortalShell";
import ResourceWeightBadge from "./ResourceWeightBadge";

function TagList({ items, tone = "neutral" }) {
  if (!items || items.length === 0) {
    return <span style={{ color: "var(--text-2)" }}>—</span>;
  }
  return (
    <div style={{ display: "flex", flexWrap: "wrap", gap: ".3rem" }}>
      {items.map((item) => (
        <StatusPill key={item} tone={tone}>{item}</StatusPill>
      ))}
    </div>
  );
}

function SectionLabel({ children }) {
  return (
    <div style={{ fontSize: ".78rem", fontWeight: 700, letterSpacing: ".06em", textTransform: "uppercase", color: "var(--text-2)", marginBottom: ".4rem" }}>
      {children}
    </div>
  );
}

function CommandHint({ huntId, requiredProfiles }) {
  const profileFlags = (requiredProfiles || [])
    .map((p) => `--profile ${p}`)
    .join(" ");
  const composeCmd = profileFlags
    ? `docker compose ${profileFlags} up -d`
    : "docker compose --profile worker up -d";

  return (
    <div style={{ background: "var(--surface-2)", borderRadius: ".4rem", padding: ".85rem 1rem", marginTop: "1rem", fontSize: ".85rem" }}>
      <SectionLabel>Host-side orchestrator (run on server — not from browser)</SectionLabel>
      <div style={{ marginBottom: ".5rem" }}>
        <div style={{ color: "var(--text-2)", fontSize: ".78rem", marginBottom: ".25rem" }}>Start required Compose profiles:</div>
        <code style={{ wordBreak: "break-all", color: "var(--teal, #0d9488)" }}>{composeCmd}</code>
      </div>
      <div>
        <div style={{ color: "var(--text-2)", fontSize: ".78rem", marginBottom: ".25rem" }}>Then dispatch this hunt via the orchestrator script:</div>
        <code style={{ wordBreak: "break-all", color: "var(--teal, #0d9488)" }}>
          {`python3 scripts/run_hunt_profiles.py --hunt-id ${huntId} --token "$HUNTER_TOKEN"`}
        </code>
      </div>
      <div style={{ marginTop: ".5rem", color: "var(--text-2)", fontSize: ".78rem" }}>
        ⚠ Pass <code>$HUNTER_TOKEN</code> from your shell environment — do not paste it here.
      </div>
    </div>
  );
}

export default function ExecutionPlanPanel({ plan, huntId, showCommandHint = false }) {
  if (!plan) return null;

  return (
    <Panel
      title="Execution plan"
      subtitle={
        <div style={{ display: "flex", gap: ".5rem", alignItems: "center", flexWrap: "wrap" }}>
          <ResourceWeightBadge weight={plan.estimated_weight} />
          {plan.can_run_with_core_only && (
            <StatusPill tone="success">Core-only run</StatusPill>
          )}
        </div>
      }
    >
      {plan.warnings && plan.warnings.length > 0 && (
        <div style={{ background: "rgba(234,179,8,.1)", border: "1px solid rgba(234,179,8,.3)", borderRadius: ".4rem", padding: ".75rem 1rem", marginBottom: "1rem" }}>
          <div style={{ fontWeight: 600, color: "#d97706", marginBottom: ".4rem" }}>⚠ Warnings</div>
          <ul style={{ margin: 0, paddingLeft: "1.25rem" }}>
            {plan.warnings.map((w, i) => (
              <li key={i} style={{ fontSize: ".9rem", marginBottom: ".2rem" }}>{w}</li>
            ))}
          </ul>
        </div>
      )}

      <div style={{ display: "grid", gap: ".9rem" }}>
        <div>
          <SectionLabel>Required Compose profiles</SectionLabel>
          <TagList items={plan.required_profiles} tone="info" />
        </div>

        {plan.required_services?.length > 0 && (
          <div>
            <SectionLabel>Required services</SectionLabel>
            <TagList items={plan.required_services} tone="neutral" />
          </div>
        )}

        {plan.optional_profiles?.length > 0 && (
          <div>
            <SectionLabel>Optional profiles</SectionLabel>
            <TagList items={plan.optional_profiles} tone="neutral" />
          </div>
        )}

        {plan.external_connectors?.length > 0 && (
          <div>
            <SectionLabel>External connectors</SectionLabel>
            <TagList items={plan.external_connectors} tone="warning" />
          </div>
        )}

        {plan.local_tools?.length > 0 && (
          <div>
            <SectionLabel>Local tools</SectionLabel>
            <TagList items={plan.local_tools} tone="info" />
          </div>
        )}

        {plan.selected_connectors?.length > 0 && (
          <div>
            <SectionLabel>Selected connectors ({plan.selected_connectors.length})</SectionLabel>
            <div style={{ overflowX: "auto" }}>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: ".87rem" }}>
                <thead>
                  <tr>
                    {["Name", "Template", "Mode", "VPN", "Credentials", "External"].map((h) => (
                      <th key={h} style={{ textAlign: "left", padding: ".35rem .6rem", borderBottom: "1px solid var(--border)", color: "var(--text-2)", fontWeight: 600, whiteSpace: "nowrap" }}>
                        {h}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {plan.selected_connectors.map((c) => {
                    const credTone = c.credential_status === "configured" ? "success"
                      : c.credential_status === "missing" ? "critical"
                      : "neutral";
                    return (
                      <tr key={c.connector_id}>
                        <td style={{ padding: ".35rem .6rem" }}>{c.name}</td>
                        <td style={{ padding: ".35rem .6rem", color: "var(--text-2)" }}>{c.template_name}</td>
                        <td style={{ padding: ".35rem .6rem", fontSize: ".8rem", color: "var(--text-2)" }}>{c.connection_mode}</td>
                        <td style={{ padding: ".35rem .6rem" }}>{c.requires_vpn ? <StatusPill tone="warning">Yes</StatusPill> : "—"}</td>
                        <td style={{ padding: ".35rem .6rem" }}>
                          <StatusPill tone={credTone}>{c.credential_status || "—"}</StatusPill>
                        </td>
                        <td style={{ padding: ".35rem .6rem" }}>{c.external ? "Yes" : "No"}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {plan.reasons?.length > 0 && (
          <div>
            <SectionLabel>Why these profiles?</SectionLabel>
            <ul style={{ margin: 0, paddingLeft: "1.25rem" }}>
              {plan.reasons.map((r, i) => (
                <li key={i} style={{ fontSize: ".9rem", color: "var(--text-2)", marginBottom: ".2rem" }}>{r}</li>
              ))}
            </ul>
          </div>
        )}
      </div>

      {showCommandHint && huntId && (
        <CommandHint huntId={huntId} requiredProfiles={plan.required_profiles} />
      )}

      <div style={{ marginTop: "1rem", fontSize: ".82rem", color: "var(--text-2)", borderTop: "1px solid var(--border)", paddingTop: ".75rem" }}>
        ℹ HUNTER does not start Docker containers from the browser. Start the required Compose profiles on the host before launching a hunt.
      </div>
    </Panel>
  );
}
