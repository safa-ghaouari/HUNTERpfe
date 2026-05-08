import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  FormField, FormInput, FormSelect, FormTextarea, LoadingState,
  Panel, PortalPageHeader, useToast,
} from "../../../components/PortalShell";
import { hunts } from "../../../services/huntsApi";
import { clients } from "../../../services/clientsApi";

const JOB_TYPE_OPTS = [
  { value: "full_hunt",   label: "Full hunt — collection → NLP → correlation → report (recommended)" },
  { value: "collection",  label: "Collection only — fetch CTI feeds" },
  { value: "nlp",         label: "NLP only — extract IoCs from existing data" },
  { value: "correlation", label: "Correlation only — match IoCs against client logs" },
  { value: "report_gen",  label: "Report generation only" },
];

export default function HuntCreatePage() {
  const navigate = useNavigate();
  const toast    = useToast();

  const [clientList, setClientList] = useState([]);
  const [clientsLoading, setClientsLoading] = useState(true);

  const [jobType,    setJobType]    = useState("full_hunt");
  const [clientId,   setClientId]   = useState("");
  const [theme,      setTheme]      = useState("");
  const [periodDays, setPeriodDays] = useState("30");
  const [seedText,   setSeedText]   = useState("");

  const [saving,     setSaving]     = useState(false);
  const [saveError,  setSaveError]  = useState("");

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
    if (clientId)         payload.client_id   = clientId;
    if (theme.trim())     payload.theme        = theme.trim();
    if (periodDays)       payload.period_days  = days;
    if (seedText.trim())  payload.seed_text    = seedText.trim();

    setSaving(true);
    try {
      const r = await hunts.create(payload);
      toast("Hunt created and queued.", "success");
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

  if (clientsLoading) {
    return (
      <AdminLayout>
        <div className="portal-page-grid"><LoadingState /></div>
      </AdminLayout>
    );
  }

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Hunts"
          title="New hunt"
          subtitle="Configure and launch a threat hunting job"
          actions={
            <button
              className="portal-button portal-button--secondary"
              onClick={() => navigate("/admin/hunts")}
            >
              Cancel
            </button>
          }
        />

        <form onSubmit={handleSubmit} style={{ maxWidth: 680 }}>
          {saveError && (
            <div className="login-error" style={{ marginBottom: "1.25rem" }}>{saveError}</div>
          )}

          <Panel title="Hunt configuration">
            <FormField label="Hunt type" required>
              <FormSelect value={jobType} onChange={setJobType} options={JOB_TYPE_OPTS} />
            </FormField>

            <FormField label="Client" hint="Leave blank for a platform-wide hunt (no client scope).">
              <FormSelect value={clientId} onChange={setClientId} options={clientOpts} />
            </FormField>

            <FormField label="Theme / topic" hint="Free-text topic to guide CTI collection. e.g. 'ransomware targeting healthcare'">
              <FormInput
                value={theme}
                onChange={setTheme}
                placeholder="e.g. ransomware, APT, phishing campaigns"
              />
            </FormField>

            <FormField label="Period (days)" hint="How many days of historical data to include. 1–365.">
              <FormInput
                type="number"
                value={periodDays}
                onChange={setPeriodDays}
                placeholder="30"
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
          </Panel>

          <Panel title="What happens next?" subtitle="Creating the hunt queues it immediately.">
            <div style={{ fontSize: ".9rem", color: "var(--text-2)", lineHeight: 1.7 }}>
              <p style={{ margin: "0 0 .5rem" }}>
                The hunt will be dispatched to the Celery worker queue as soon as you submit.
                Status starts as <strong>Pending</strong> and transitions to <strong>Running</strong>
                once a worker picks it up.
              </p>
              <p style={{ margin: 0 }}>
                Use the <strong>Execution Plan</strong> and <strong>Preflight</strong> tabs on the hunt
                detail page to verify that the required Compose profiles and services are available.
              </p>
            </div>
          </Panel>

          <div style={{ display: "flex", gap: ".75rem", marginTop: ".5rem" }}>
            <button
              className="portal-button portal-button--primary"
              type="submit"
              disabled={saving}
            >
              {saving ? "Creating…" : "Create & queue hunt"}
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
