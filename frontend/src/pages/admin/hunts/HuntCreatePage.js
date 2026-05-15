import React, { useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  FormField, FormInput, FormSelect, FormTextarea, LoadingState,
  Panel, PortalPageHeader, useToast,
} from "../../../components/PortalShell";
import { hunts } from "../../../services/huntsApi";
import { clients } from "../../../services/clientsApi";
import { hypotheses } from "../../../services/hypothesisApi";

const JOB_TYPE_OPTS = [
  { value: "full_hunt",   label: "Full hunt — collection → NLP → correlation → report (recommended)" },
  { value: "collection",  label: "Collection only — fetch CTI feeds" },
  { value: "nlp",         label: "NLP only — extract IoCs from existing data" },
  { value: "correlation", label: "Correlation only — match IoCs against client logs" },
  { value: "report_gen",  label: "Report generation only" },
];

const SEVERITY_COLOR = {
  critical: { bg: "#fee2e2", text: "#7f1d1d" },
  high:     { bg: "#fef3c7", text: "#92400e" },
  medium:   { bg: "#dbeafe", text: "#1e3a5f" },
  low:      { bg: "#d1fae5", text: "#065f46" },
};

export default function HuntCreatePage() {
  const navigate        = useNavigate();
  const toast           = useToast();
  const [searchParams]  = useSearchParams();

  // Hypothesis from library (set when arriving from HypothesisLibraryPage)
  const hypothesisId   = searchParams.get("hypothesis");
  const hypothesisName = searchParams.get("name");

  const [hypothesis,     setHypothesis]     = useState(null);
  const [hypothesisLoading, setHypLoading]  = useState(!!hypothesisId);

  const [clientList,     setClientList]     = useState([]);
  const [clientsLoading, setClientsLoading] = useState(true);

  const [jobType,    setJobType]    = useState("full_hunt");
  const [clientId,   setClientId]   = useState("");
  const [theme,      setTheme]      = useState("");
  const [periodDays, setPeriodDays] = useState("30");
  const [seedText,   setSeedText]   = useState("");

  const [saving,     setSaving]     = useState(false);
  const [saveError,  setSaveError]  = useState("");

  // Load hypothesis details if coming from library
  useEffect(() => {
    if (!hypothesisId) return;
    hypotheses.get(hypothesisId)
      .then((r) => setHypothesis(r.data))
      .catch(() => {})
      .finally(() => setHypLoading(false));
  }, [hypothesisId]);

  useEffect(() => {
    clients.list()
      .then((r) => setClientList(r.data || []))
      .catch(() => {})
      .finally(() => setClientsLoading(false));
  }, []);

  const clientOpts = [
    { value: "", label: "— No specific client —" },
    ...(clientList.map((c) => ({ value: c.id, label: c.name }))),
  ];

  async function handleSubmit(e) {
    e.preventDefault();
    setSaveError("");

    const days = parseInt(periodDays, 10);
    if (periodDays && (isNaN(days) || days < 1 || days > 365)) {
      setSaveError("Period must be between 1 and 365 days.");
      return;
    }

    const payload = { type: jobType };
    if (clientId)           payload.client_id     = clientId;
    if (periodDays)         payload.period_days   = days;

    if (hypothesis) {
      // Hypothesis-first mode — the pipeline reads theme/keywords from the hypothesis
      payload.hypothesis_id = hypothesis.id;
    } else {
      // Manual mode — use free-text fields
      if (theme.trim())    payload.theme     = theme.trim();
      if (seedText.trim()) payload.seed_text = seedText.trim();
    }

    setSaving(true);
    try {
      const r = await hunts.create(payload);
      if (typeof toast === "function") toast("Hunt created and queued.", "success");
      navigate(`/admin/hunts/${r.data.id}`, { replace: true });
    } catch (err) {
      const detail = err.response?.data?.detail;
      setSaveError(
        Array.isArray(detail)
          ? detail.map((d) => d.msg).join("; ")
          : typeof detail === "string" ? detail : "Failed to create hunt."
      );
    } finally {
      setSaving(false);
    }
  }

  if (clientsLoading || hypothesisLoading) {
    return (
      <AdminLayout>
        <div className="portal-page-grid"><LoadingState /></div>
      </AdminLayout>
    );
  }

  const sev = hypothesis ? (SEVERITY_COLOR[hypothesis.severity_hint] || SEVERITY_COLOR.medium) : null;

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Hunts"
          title={hypothesis ? `Hunt: ${hypothesis.attack_name}` : "New hunt"}
          subtitle={
            hypothesis
              ? `${hypothesis.mitre_technique_id} · ${hypothesis.mitre_tactic}`
              : "Configure and launch a threat hunting job"
          }
          actions={
            <div style={{ display: "flex", gap: ".6rem" }}>
              <button
                className="portal-button portal-button--secondary"
                onClick={() => navigate("/admin/hunts/hypotheses")}
              >
                ← Back to library
              </button>
              <button
                className="portal-button portal-button--secondary"
                onClick={() => navigate("/admin/hunts")}
              >
                Cancel
              </button>
            </div>
          }
        />

        <form onSubmit={handleSubmit} style={{ maxWidth: 680 }}>
          {saveError && (
            <div className="login-error" style={{ marginBottom: "1.25rem" }}>{saveError}</div>
          )}

          {/* ── Hypothesis summary banner ── */}
          {hypothesis && (
            <div style={{
              padding: "1rem 1.2rem", borderRadius: 10, marginBottom: "1.25rem",
              background: sev.bg, border: `1px solid ${sev.text}22`,
              display: "flex", flexDirection: "column", gap: ".5rem",
            }}>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: ".5rem" }}>
                <div style={{ fontWeight: 700, fontSize: ".92rem", color: sev.text }}>
                  {hypothesis.attack_name}
                </div>
                <span style={{
                  fontSize: ".68rem", fontWeight: 700,
                  padding: ".15rem .45rem", borderRadius: 999,
                  background: sev.text + "22", color: sev.text,
                }}>
                  {hypothesis.severity_hint.toUpperCase()}
                </span>
              </div>
              <div style={{ fontSize: ".78rem", color: sev.text, opacity: .85, lineHeight: 1.5 }}>
                {hypothesis.description}
              </div>
              <div style={{ display: "flex", gap: ".4rem", flexWrap: "wrap", marginTop: ".25rem" }}>
                <span style={{
                  fontSize: ".68rem", fontWeight: 600, padding: ".12rem .4rem",
                  borderRadius: 4, background: sev.text + "18", color: sev.text, fontFamily: "monospace",
                }}>
                  {hypothesis.mitre_technique_id}
                </span>
                {hypothesis.observable_types.map((t) => (
                  <span key={t} style={{
                    fontSize: ".65rem", fontWeight: 600, padding: ".1rem .35rem",
                    borderRadius: 4, background: sev.text + "12", color: sev.text,
                    textTransform: "uppercase", letterSpacing: ".04em",
                  }}>
                    {t}
                  </span>
                ))}
              </div>
              <div style={{ fontSize: ".72rem", color: sev.text, opacity: .7 }}>
                Keywords: {hypothesis.search_keywords.slice(0, 6).join(", ")}
                {hypothesis.search_keywords.length > 6 ? ` +${hypothesis.search_keywords.length - 6} more` : ""}
              </div>
            </div>
          )}

          <Panel title="Hunt configuration">
            <FormField label="Hunt type" required>
              <FormSelect value={jobType} onChange={setJobType} options={JOB_TYPE_OPTS} />
            </FormField>

            <FormField
              label="Client"
              hint={
                hypothesis
                  ? "Select which client's environment to hunt in."
                  : "Leave blank for a platform-wide hunt (no client scope)."
              }
            >
              <FormSelect value={clientId} onChange={setClientId} options={clientOpts} />
            </FormField>

            <FormField label="Period (days)" hint="How many days of historical data to include. 1–365.">
              <FormInput
                type="number"
                value={periodDays}
                onChange={setPeriodDays}
                placeholder="30"
              />
            </FormField>

            {/* Manual fields — only shown when NOT in hypothesis mode */}
            {!hypothesis && (
              <>
                <FormField label="Theme / topic" hint="Free-text topic to guide CTI collection. e.g. 'ransomware targeting healthcare'">
                  <FormInput
                    value={theme}
                    onChange={setTheme}
                    placeholder="e.g. ransomware, APT, phishing campaigns"
                  />
                </FormField>

                <FormField
                  label="Seed text"
                  hint="Optional — paste a threat report, IOC list, or investigation notes to seed the hunt."
                >
                  <FormTextarea
                    value={seedText}
                    onChange={setSeedText}
                    placeholder="Paste threat intel, IoCs, or free-text context here…"
                    rows={6}
                  />
                </FormField>
              </>
            )}

            {/* Hypothesis note */}
            {hypothesis && (
              <div style={{
                padding: ".65rem .85rem", borderRadius: 7, fontSize: ".78rem",
                background: "var(--surface-2)", color: "var(--text-2)", lineHeight: 1.55,
              }}>
                The hunt theme, search keywords, and MITRE technique are automatically set from the
                selected hypothesis. You only need to choose a client and click Start Hunt.
              </div>
            )}
          </Panel>

          <Panel title="What happens next?" subtitle="Creating the hunt queues it immediately.">
            <div style={{ fontSize: ".9rem", color: "var(--text-2)", lineHeight: 1.7 }}>
              {hypothesis ? (
                <p style={{ margin: 0 }}>
                  The pipeline will focus on <strong>{hypothesis.attack_name}</strong> — collecting relevant
                  CTI, extracting <strong>{hypothesis.observable_types.join(", ")}</strong> indicators,
                  running NLP classification, correlating against{" "}
                  {clientId ? "the selected client's logs" : "all client environments"},
                  and mapping findings to <strong>{hypothesis.mitre_technique_id}</strong>.
                </p>
              ) : (
                <>
                  <p style={{ margin: "0 0 .5rem" }}>
                    The hunt will be dispatched to the Celery worker queue as soon as you submit.
                    Status starts as <strong>Pending</strong> and transitions to <strong>Running</strong>
                    once a worker picks it up.
                  </p>
                  <p style={{ margin: 0 }}>
                    Or pick a structured pattern from the{" "}
                    <span
                      style={{ color: "var(--accent)", cursor: "pointer", textDecoration: "underline" }}
                      onClick={() => navigate("/admin/hunts/hypotheses")}
                    >
                      Hypothesis Library
                    </span>{" "}
                    — it fills in the details automatically.
                  </p>
                </>
              )}
            </div>
          </Panel>

          <div style={{ display: "flex", gap: ".75rem", marginTop: ".5rem" }}>
            <button
              className="portal-button portal-button--primary"
              type="submit"
              disabled={saving}
            >
              {saving ? "Creating…" : hypothesis ? `Start hunt: ${hypothesisName || hypothesis.attack_name}` : "Create & queue hunt"}
            </button>
            <button
              className="portal-button portal-button--secondary"
              type="button"
              onClick={() => navigate("/admin/hunts")}
            >
              Cancel
            </button>
          </div>
        </form>
      </div>
    </AdminLayout>
  );
}
