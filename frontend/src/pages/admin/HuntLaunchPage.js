import React, { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import AdminLayout from "../../components/layouts/AdminLayout";
import {
  Icon,
  PortalPageHeader,
  useToast,
} from "../../components/PortalShell";
import { clients as clientsApi } from "../../api/clientsApi";
import { hypotheses as hypothesesApi } from "../../api/hypothesisApi";
import { hunts } from "../../api/huntsApi";

const DRAFT_KEY = "hunter-launch-center-draft";

const SOURCE_OPTIONS = [
  { value: "all", label: "All connected sources", short: "All sources" },
  { value: "wazuh", label: "Wazuh SIEM", short: "Wazuh" },
  { value: "secureworks", label: "Secureworks XDR", short: "Secureworks" },
  { value: "fortinet", label: "Fortinet Firewall", short: "Fortinet" },
];

const PERIOD_OPTIONS = [
  { value: "7", label: "Last 7 days", short: "7 days" },
  { value: "1", label: "Last 24 hours", short: "24 hours" },
  { value: "30", label: "Last 30 days", short: "30 days" },
];

const PRIORITY_OPTIONS = [
  { value: "standard", label: "Standard" },
  { value: "high", label: "High priority" },
  { value: "low", label: "Low priority" },
];

const IOC_OPTIONS = [
  { value: "all", label: "All IoC types", short: "All types" },
  { value: "network", label: "Network indicators: IP, Domain, URL", short: "Network" },
  { value: "malware", label: "Malware indicators: Hash, Domain, URL", short: "Malware" },
  { value: "cve", label: "Vulnerability indicators: CVE only", short: "CVE only" },
  { value: "custom", label: "Custom selection", short: "Custom" },
];

const IOC_TARGETS = {
  network: ["ip", "domain", "url"],
  malware: ["hash", "domain", "url"],
  cve: ["cve"],
  custom: ["ip", "domain", "url", "hash", "cve"],
};

const STEPS = [
  { number: "01", label: "Target" },
  { number: "02", label: "Hypothesis" },
  { number: "03", label: "Scope" },
  { number: "04", label: "Review" },
];

const PIPELINE_PHASES = [
  {
    title: "Collect",
    detail: "Retrieve CTI and client telemetry.",
    icon: "sources",
  },
  {
    title: "Correlate",
    detail: "Match IoCs with internal events.",
    icon: "jobs",
  },
  {
    title: "Report",
    detail: "Generate findings and recommendations.",
    icon: "reports",
  },
];

const DEFAULT_CONFIG = {
  client: "",
  source: SOURCE_OPTIONS[0].value,
  hypothesis: "",
  period: PERIOD_OPTIONS[0].value,
  priority: PRIORITY_OPTIONS[0].value,
  iocTypes: IOC_OPTIONS[0].value,
};

function readInitialConfig() {
  try {
    const draft = JSON.parse(localStorage.getItem(DRAFT_KEY) || "null");
    return { ...DEFAULT_CONFIG, ...(draft || {}) };
  } catch {
    return DEFAULT_CONFIG;
  }
}

function responseItems(payload) {
  if (Array.isArray(payload)) return payload;
  if (Array.isArray(payload?.items)) return payload.items;
  if (Array.isArray(payload?.results)) return payload.results;
  if (Array.isArray(payload?.data)) return payload.data;
  return [];
}

function toTitle(value) {
  return String(value || "")
    .replace(/[_-]/g, " ")
    .replace(/\b\w/g, (char) => char.toUpperCase());
}

function findOption(options, value, fallback) {
  return options.find((option) => option.value === value) || options[0] || fallback;
}

function mapClient(client) {
  return {
    value: String(client.id),
    apiId: client.id,
    label: client.name,
  };
}

function mapHypothesis(hypothesis) {
  const name = hypothesis.attack_name || hypothesis.name || hypothesis.title || "Threat hypothesis";
  const tactic = hypothesis.mitre_tactic || hypothesis.attack_category || hypothesis.category || "";
  return {
    value: String(hypothesis.id),
    apiId: hypothesis.id,
    label: hypothesis.mitre_technique_id ? `${name} - ${hypothesis.mitre_technique_id}` : name,
    summary: name,
    severity: toTitle(hypothesis.severity_hint || hypothesis.severity || "high"),
    mitre: hypothesis.mitre_technique_id || "Mapped",
    focus: tactic ? toTitle(tactic) : "Threat activity",
    observableTypes: hypothesis.observable_types || [],
  };
}

function LaunchSelect({ label, value, onChange, options, placeholder, disabled }) {
  return (
    <label className="launch-center-field">
      <span>{label}</span>
      <select value={value} onChange={(event) => onChange(event.target.value)} disabled={disabled || options.length === 0}>
        {placeholder ? <option value="">{placeholder}</option> : null}
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
    </label>
  );
}

function SummaryRow({ label, value }) {
  return (
    <div className="launch-center-summary-row">
      <span>{label}</span>
      <b>{value}</b>
    </div>
  );
}

export default function HuntLaunchPage() {
  const navigate = useNavigate();
  const toast = useToast();

  const [config, setConfig] = useState(readInitialConfig);
  const [clientOptions, setClientOptions] = useState([]);
  const [hypothesisOptions, setHypothesisOptions] = useState([]);
  const [loadingOptions, setLoadingOptions] = useState(true);
  const [saving, setSaving] = useState(false);
  const [launchError, setLaunchError] = useState("");

  useEffect(() => {
    let mounted = true;

    Promise.allSettled([
      clientsApi.list(),
      hypothesesApi.list(),
    ]).then(([clientResult, hypothesisResult]) => {
      if (!mounted) return;

      if (clientResult.status === "fulfilled") {
        const loadedClients = responseItems(clientResult.value.data)
          .filter((client) => client?.id && client?.name)
          .map(mapClient);

        setClientOptions(loadedClients);
        setConfig((current) => (
          loadedClients.some((client) => client.value === current.client)
            ? current
            : { ...current, client: loadedClients[0]?.value || "" }
        ));
      }

      if (hypothesisResult.status === "fulfilled") {
        const loadedHypotheses = responseItems(hypothesisResult.value.data)
          .filter((hypothesis) => hypothesis?.id)
          .map(mapHypothesis);

        setHypothesisOptions(loadedHypotheses);
        setConfig((current) => (
          loadedHypotheses.some((hypothesis) => hypothesis.value === current.hypothesis)
            ? current
            : { ...current, hypothesis: loadedHypotheses[0]?.value || "" }
        ));
      }

      setLoadingOptions(false);
    });

    return () => {
      mounted = false;
    };
  }, []);

  const selected = useMemo(() => ({
    client: findOption(clientOptions, config.client, { value: "", label: "No client selected" }),
    source: findOption(SOURCE_OPTIONS, config.source, SOURCE_OPTIONS[0]),
    hypothesis: findOption(hypothesisOptions, config.hypothesis, {
      value: "",
      label: "No threat hypotheses available",
      summary: "No hypothesis selected",
      severity: "-",
      mitre: "-",
      focus: "-",
    }),
    period: findOption(PERIOD_OPTIONS, config.period, PERIOD_OPTIONS[0]),
    priority: findOption(PRIORITY_OPTIONS, config.priority, PRIORITY_OPTIONS[0]),
    iocTypes: findOption(IOC_OPTIONS, config.iocTypes, IOC_OPTIONS[0]),
  }), [clientOptions, config, hypothesisOptions]);

  function updateConfig(key, value) {
    setLaunchError("");
    setConfig((current) => ({ ...current, [key]: value }));
  }

  function saveDraft() {
    localStorage.setItem(DRAFT_KEY, JSON.stringify(config));
    if (typeof toast === "function") {
      toast("Draft saved.", "success");
    }
  }

  function resetConfig() {
    localStorage.removeItem(DRAFT_KEY);
    setLaunchError("");
    setConfig({
      ...DEFAULT_CONFIG,
      client: clientOptions[0]?.value || "",
      hypothesis: hypothesisOptions[0]?.value || "",
    });
    if (typeof toast === "function") {
      toast("Draft cleared.", "info");
    }
  }

  async function launchHunt() {
    setSaving(true);
    setLaunchError("");

    if (!selected.hypothesis.apiId) {
      setSaving(false);
      setLaunchError("Select a real threat hypothesis before launching.");
      return;
    }

    const extractTargets = IOC_TARGETS[selected.iocTypes.value] || [];
    const payload = {
      type: "full_hunt",
      period_days: Number(selected.period.value),
      params: {
        priority: selected.priority.value,
        source_scope: selected.source.value,
        ioc_scope: selected.iocTypes.value,
      },
    };

    if (selected.client.apiId) payload.client_id = selected.client.apiId;
    if (selected.source.value !== "all") payload.platform = selected.source.value;
    payload.hypothesis_id = selected.hypothesis.apiId;
    if (extractTargets.length > 0) {
      payload.extract_targets = extractTargets;
      payload.params.extract_targets = extractTargets;
    }

    try {
      const response = await hunts.create(payload);
      localStorage.removeItem(DRAFT_KEY);
      if (typeof toast === "function") {
        toast("Hunt launched successfully.", "success");
      }
      navigate(`/admin/hunts/${response.data.id}`, { replace: true });
    } catch (error) {
      const detail = error?.response?.data?.detail || error?.message || "Unknown error";
      setLaunchError(`Failed to launch hunt: ${detail}`);
      if (typeof toast === "function") {
        toast("Failed to launch hunt.", "error");
      }
    } finally {
      setSaving(false);
    }
  }

  return (
    <AdminLayout>
      <div className="portal-page-grid launch-center-page">
        <PortalPageHeader
          eyebrow="Launch Center"
          title="Start a Threat Hunt - Dropdown Version"
          subtitle="Select a client, choose the data scope, define the attack hypothesis, then launch one clear hunting operation."
          actions={
            <div className="launch-center-actions">
              <button type="button" className="portal-button portal-button--secondary" onClick={resetConfig} disabled={saving}>
                <Icon name="dashboard" size={15} />
                Cancel
              </button>
              <button type="button" className="portal-button portal-button--secondary" onClick={saveDraft} disabled={saving}>
                <Icon name="reports" size={15} />
                Save draft
              </button>
            </div>
          }
        />

        <section className="launch-center-steps" aria-label="Launch progress">
          {STEPS.map((step) => (
            <div className="launch-center-step is-active" key={step.number}>
              <span>Step {step.number}</span>
              <strong>{step.label}</strong>
            </div>
          ))}
        </section>

        <div className="launch-center-grid">
          <section className="panel launch-center-card">
            <div className="launch-center-card__body">
              <div className="launch-center-card__header">
                <div>
                  <h2>Hunt Configuration</h2>
                  <p>
                    A simplified form with dropdown lists only for client, source, hypothesis, period, priority and IoC types.
                  </p>
                </div>
                {loadingOptions && <span className="launch-center-sync">Syncing options</span>}
              </div>

              <div className="launch-center-section">
                <div className="launch-center-two">
                  <LaunchSelect
                    label="Client"
                    value={config.client}
                    onChange={(value) => updateConfig("client", value)}
                    options={clientOptions}
                    placeholder={clientOptions.length ? "Select a client" : "No clients available"}
                  />
                  <LaunchSelect
                    label="Data source"
                    value={config.source}
                    onChange={(value) => updateConfig("source", value)}
                    options={SOURCE_OPTIONS}
                  />
                </div>
              </div>

              <div className="launch-center-section">
                <LaunchSelect
                  label="Threat hypothesis"
                  value={config.hypothesis}
                  onChange={(value) => updateConfig("hypothesis", value)}
                  options={hypothesisOptions}
                  placeholder={hypothesisOptions.length ? "Select a threat hypothesis" : "No threat hypotheses available"}
                />
                <div className="launch-center-mini">
                  <div>
                    <span>Severity</span>
                    <b>{selected.hypothesis.severity}</b>
                  </div>
                  <div>
                    <span>MITRE</span>
                    <b>{selected.hypothesis.mitre}</b>
                  </div>
                  <div>
                    <span>Focus</span>
                    <b>{selected.hypothesis.focus}</b>
                  </div>
                </div>
              </div>

              <div className="launch-center-section">
                <div className="launch-center-two">
                  <LaunchSelect
                    label="Analysis period"
                    value={config.period}
                    onChange={(value) => updateConfig("period", value)}
                    options={PERIOD_OPTIONS}
                  />
                  <LaunchSelect
                    label="Priority"
                    value={config.priority}
                    onChange={(value) => updateConfig("priority", value)}
                    options={PRIORITY_OPTIONS}
                  />
                </div>
                <div className="launch-center-field-spacer">
                  <LaunchSelect
                    label="IoC types to include"
                    value={config.iocTypes}
                    onChange={(value) => updateConfig("iocTypes", value)}
                    options={IOC_OPTIONS}
                  />
                </div>
              </div>

              <div className="launch-center-section">
                <div className="launch-center-label">Pipeline</div>
                <div className="launch-center-pipeline">
                  {PIPELINE_PHASES.map((phase, index) => (
                    <React.Fragment key={phase.title}>
                      <div className="launch-center-phase">
                        <div className="launch-center-phase__icon">
                          <Icon name={phase.icon} size={18} />
                        </div>
                        <div>
                          <strong>{phase.title}</strong>
                          <small>{phase.detail}</small>
                        </div>
                      </div>
                      {index < PIPELINE_PHASES.length - 1 && (
                        <div className="launch-center-arrow" aria-hidden="true">
                          &gt;
                        </div>
                      )}
                    </React.Fragment>
                  ))}
                </div>
              </div>

              {launchError && (
                <div className="launch-center-error" role="alert">
                  {launchError}
                </div>
              )}

              <div className="launch-center-bar">
                <div>
                  <strong>Ready to launch</strong>
                  <p>This hunt will run in the background and results will appear in Hunts, Alerts, Correlations, and Reports.</p>
                </div>
                <button type="button" className="portal-button portal-button--primary" onClick={launchHunt} disabled={saving || !selected.hypothesis.apiId}>
                  <Icon name="launch" size={16} />
                  {saving ? "Launching..." : "Launch Hunt"}
                </button>
              </div>
            </div>
          </section>

          <aside className="panel launch-center-summary">
            <div className="launch-center-card__body">
              <h2>Operation Summary</h2>
              <p className="launch-center-summary__hint">Quick review before starting.</p>
              <SummaryRow label="Client" value={selected.client.label} />
              <SummaryRow label="Source" value={selected.source.short || selected.source.label} />
              <SummaryRow label="Hypothesis" value={selected.hypothesis.summary} />
              <SummaryRow label="Period" value={selected.period.short || selected.period.label} />
              <SummaryRow label="Priority" value={selected.priority.label} />
              <SummaryRow label="IoCs" value={selected.iocTypes.short || selected.iocTypes.label} />

              <div className="launch-center-mini launch-center-mini--summary">
                <div>
                  <span>Mode</span>
                  <b>Full hunt</b>
                </div>
                <div>
                  <span>Status</span>
                  <b>Ready</b>
                </div>
                <div>
                  <span>Output</span>
                  <b>Report</b>
                </div>
              </div>

              <div className={selected.hypothesis.apiId ? "launch-center-ready" : "launch-center-error"}>
                {selected.hypothesis.apiId ? "Configuration is complete" : "Select a real threat hypothesis to launch"}
              </div>
            </div>
          </aside>
        </div>
      </div>
    </AdminLayout>
  );
}
