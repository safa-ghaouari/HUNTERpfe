import React, { useEffect, useState } from "react";
import { Panel, StatusPill } from "../PortalShell";
import AlertVerdictBadge from "./AlertVerdictBadge";
import { alerts } from "../../services/alertsApi";

export default function VerdictSuggestionCard({ alertId, onApply }) {
  const [suggestion, setSuggestion] = useState(null);
  const [loading, setLoading]       = useState(true);
  const [error, setError]           = useState("");

  useEffect(() => {
    alerts.getSuggestion(alertId)
      .then((r) => { setSuggestion(r.data); setError(""); })
      .catch((e) => {
        if (e.response?.status === 404) setError("no_suggestion");
        else setError("load_failed");
      })
      .finally(() => setLoading(false));
  }, [alertId]);

  if (loading || error) return null;

  return (
    <Panel title="Verdict suggestion" subtitle="AI-assisted analysis — review before applying">
      <div style={{ display: "flex", gap: "1.25rem", alignItems: "flex-start", flexWrap: "wrap", marginBottom: ".75rem" }}>
        <div>
          <div style={{ fontSize: ".78rem", color: "var(--text-2)", marginBottom: ".3rem" }}>Suggested verdict</div>
          <AlertVerdictBadge verdict={suggestion.suggested_verdict} />
        </div>
        <div>
          <div style={{ fontSize: ".78rem", color: "var(--text-2)", marginBottom: ".3rem" }}>Confidence</div>
          <StatusPill tone={suggestion.confidence >= 70 ? "success" : suggestion.confidence >= 40 ? "info" : "neutral"}>
            {suggestion.confidence}%
          </StatusPill>
        </div>
      </div>

      {suggestion.reasons?.length > 0 && (
        <div style={{ marginBottom: ".75rem" }}>
          <div style={{ fontSize: ".78rem", color: "var(--text-2)", marginBottom: ".3rem" }}>Reasoning</div>
          <ul style={{ margin: 0, paddingLeft: "1.25rem" }}>
            {suggestion.reasons.map((r, i) => (
              <li key={i} style={{ fontSize: ".9rem", marginBottom: ".15rem" }}>{r}</li>
            ))}
          </ul>
        </div>
      )}

      {onApply && (
        <div>
          <button
            className="portal-button portal-button--secondary portal-button--sm"
            type="button"
            onClick={() => onApply(suggestion)}
          >
            Apply to triage form
          </button>
          <div style={{ fontSize: ".78rem", color: "var(--text-2)", marginTop: ".3rem" }}>
            Fills the form — does not auto-submit. Review and save manually.
          </div>
        </div>
      )}
    </Panel>
  );
}
