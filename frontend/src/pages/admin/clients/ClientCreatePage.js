import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  FormField, FormInput, Panel, PortalPageHeader, StatusPill,
} from "../../../components/PortalShell";
import { clients } from "../../../services/clientsApi";

// ── Constants ──────────────────────────────────────────────────────────────────

const STEPS = [
  { id: 1, label: "Client Info" },
  { id: 2, label: "Credentials" },
  { id: 3, label: "Review & Create" },
];

function generateStrongPassword() {
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*";
  const arr = new Uint8Array(24);
  crypto.getRandomValues(arr);
  return Array.from(arr, (b) => chars[b % chars.length]).join("");
}

// ── Step progress bar ──────────────────────────────────────────────────────────

function StepBar({ current }) {
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 0, marginBottom: "2rem" }}>
      {STEPS.map((step, idx) => {
        const done   = step.id < current;
        const active = step.id === current;
        return (
          <React.Fragment key={step.id}>
            <div style={{ display: "flex", flexDirection: "column", alignItems: "center", flex: 1 }}>
              <div style={{
                width: 28, height: 28, borderRadius: "50%",
                display: "flex", alignItems: "center", justifyContent: "center",
                fontSize: ".8rem", fontWeight: 700,
                background: (done || active) ? "var(--accent)" : "var(--surface-2)",
                color:      (done || active) ? "#fff" : "var(--text-3)",
                border:     active ? "2px solid var(--accent)" : "2px solid transparent",
                boxShadow:  active ? "0 0 0 3px var(--accent-10)" : "none",
                transition: "all .2s",
              }}>
                {done ? "✓" : step.id}
              </div>
              <span style={{
                fontSize: ".72rem", marginTop: 4,
                fontWeight: active ? 700 : 400,
                color: active ? "var(--accent)" : done ? "var(--text-2)" : "var(--text-3)",
                whiteSpace: "nowrap",
              }}>
                {step.label}
              </span>
            </div>
            {idx < STEPS.length - 1 && (
              <div style={{
                height: 2, flex: 2,
                background: done ? "var(--accent)" : "var(--border)",
                marginBottom: 20, transition: "background .2s",
              }} />
            )}
          </React.Fragment>
        );
      })}
    </div>
  );
}

// ── Copy button ────────────────────────────────────────────────────────────────

function CopyButton({ text }) {
  const [copied, setCopied] = useState(false);
  function handleCopy() {
    navigator.clipboard.writeText(text).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }).catch(() => {});
  }
  return (
    <button
      className="portal-button portal-button--secondary"
      type="button"
      onClick={handleCopy}
      style={{ flexShrink: 0 }}
    >
      {copied ? "Copied ✓" : "Copy"}
    </button>
  );
}

// ── Success panel ──────────────────────────────────────────────────────────────

function SuccessPanel({ result, password, onDone }) {
  const rows = [
    { label: "Client ID",  value: result.client.id },
    { label: "Email",      value: result.user_email },
    { label: "Password",   value: password, sensitive: true },
    { label: "Login URL",  value: result.login_url },
  ];

  return (
    <Panel title="Client Provisioned">
      {/* Big green checkmark */}
      <div style={{ textAlign: "center", marginBottom: "1.5rem" }}>
        <div style={{
          width: 64, height: 64, borderRadius: "50%",
          background: "rgba(16,185,129,.12)", border: "2px solid #10b981",
          display: "inline-flex", alignItems: "center", justifyContent: "center",
          fontSize: "1.8rem", color: "#10b981", marginBottom: ".75rem",
        }}>
          ✓
        </div>
        <div style={{ fontWeight: 700, fontSize: "1.1rem", color: "var(--text-1)" }}>
          {result.client.name}
        </div>
        <div style={{ fontSize: ".82rem", color: "var(--text-2)", marginTop: ".25rem" }}>
          Client provisioned — connectors are configured by the client at /client/integrations.
        </div>
      </div>

      {/* Warning about password */}
      <div style={{
        padding: ".75rem 1rem", borderRadius: 6, marginBottom: "1.25rem",
        background: "rgba(221,139,18,.08)", border: "1px solid rgba(221,139,18,.3)",
        fontSize: ".82rem", color: "var(--text-2)",
      }}>
        <strong style={{ color: "var(--text-1)" }}>Save these credentials now.</strong>{" "}
        The password will not be shown again after leaving this page.
      </div>

      {/* Credential rows */}
      <div style={{ display: "flex", flexDirection: "column", gap: ".75rem", marginBottom: "1.5rem" }}>
        {rows.map(({ label, value, sensitive }) => (
          <div key={label}>
            <div style={{ fontSize: ".72rem", fontWeight: 700, textTransform: "uppercase", letterSpacing: ".04em", color: "var(--text-3)", marginBottom: ".3rem" }}>
              {label}
            </div>
            <div style={{ display: "flex", gap: ".5rem", alignItems: "center" }}>
              <div style={{
                flex: 1, padding: ".45rem .75rem", borderRadius: 6,
                background: "var(--surface-2)", border: "1px solid var(--border)",
                fontFamily: "monospace", fontSize: ".84rem", color: "var(--text-1)",
                wordBreak: "break-all",
              }}>
                {sensitive ? "••••••••••••" : value}
              </div>
              <CopyButton text={value} />
            </div>
          </div>
        ))}
      </div>

      <button
        className="portal-button portal-button--primary"
        type="button"
        onClick={onDone}
        style={{ width: "100%" }}
      >
        Done — go to client list
      </button>
    </Panel>
  );
}

// ── Main wizard ────────────────────────────────────────────────────────────────

export default function ClientCreatePage() {
  const navigate = useNavigate();

  const [step, setStep] = useState(1);
  const [form, setForm] = useState({
    name: "",
    companyName: "",
    email: "",
    password: "",
  });
  const [showPassword, setShowPassword] = useState(false);
  const [fieldErrors, setFieldErrors] = useState({});
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState("");
  const [provisionResult, setProvisionResult] = useState(null);

  function setField(key, value) {
    setForm((prev) => ({ ...prev, [key]: value }));
  }

  // ── Validation ───────────────────────────────────────────────────────────────

  function validateStep() {
    const errs = {};
    if (step === 1) {
      if (!form.name.trim())        errs.name        = "Client name is required.";
      if (!form.companyName.trim()) errs.companyName = "Company name is required.";
    }
    if (step === 2) {
      if (!form.email.trim()) {
        errs.email = "Email is required.";
      } else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(form.email)) {
        errs.email = "Enter a valid email address.";
      }
      if (!form.password || form.password.length < 8) {
        errs.password = "Password must be at least 8 characters.";
      }
    }
    setFieldErrors(errs);
    return Object.keys(errs).length === 0;
  }

  // ── Navigation ───────────────────────────────────────────────────────────────

  function goNext() {
    if (!validateStep()) return;
    setStep((s) => s + 1);
  }

  function goBack() {
    setSaveError("");
    setStep((s) => s - 1);
  }

  // ── Provision ─────────────────────────────────────────────────────────────────

  async function handleProvision() {
    if (!validateStep()) return;
    setSaveError("");
    setSaving(true);
    try {
      const r = await clients.provision({
        name:         form.name.trim(),
        company_name: form.companyName.trim(),
        email:        form.email.trim().toLowerCase(),
        password:     form.password,
      });
      setProvisionResult(r.data);
      setStep(4); // success view
    } catch (err) {
      const detail = err.response?.data?.detail;
      setSaveError(
        Array.isArray(detail) ? detail.map((d) => d.msg).join("; ")
          : typeof detail === "string" ? detail
          : "Failed to provision client."
      );
    } finally {
      setSaving(false);
    }
  }

  // ── Nav buttons ───────────────────────────────────────────────────────────────

  function navButtons(opts = {}) {
    const { nextLabel, onNext, hideNext } = opts;
    return (
      <div style={{ display: "flex", gap: ".75rem", marginTop: "1.5rem", alignItems: "center" }}>
        {step > 1 && (
          <button className="portal-button portal-button--secondary" type="button" onClick={goBack}>
            ← Back
          </button>
        )}
        {!hideNext && (
          <button
            className="portal-button portal-button--primary"
            type="button"
            onClick={onNext || goNext}
            disabled={saving}
          >
            {nextLabel || "Continue →"}
          </button>
        )}
        <button
          className="portal-button portal-button--secondary"
          type="button"
          onClick={() => navigate("/admin/clients")}
        >
          Cancel
        </button>
      </div>
    );
  }

  // ── Step renderers ────────────────────────────────────────────────────────────

  function renderStep1() {
    return (
      <Panel title="1 — Client Information">
        <FormField label="Client name" required error={fieldErrors.name}>
          <FormInput
            value={form.name}
            onChange={(v) => setField("name", v)}
            placeholder="e.g. Acme Corp"
          />
        </FormField>
        <FormField
          label="Company name"
          required
          hint="Legal or trading name of the client organisation."
          error={fieldErrors.companyName}
        >
          <FormInput
            value={form.companyName}
            onChange={(v) => setField("companyName", v)}
            placeholder="e.g. Acme Corporation Ltd."
          />
        </FormField>
        {navButtons()}
      </Panel>
    );
  }

  function renderStep2() {
    return (
      <Panel title="2 — Initial Login Credentials">
        <p style={{ fontSize: ".87rem", color: "var(--text-3)", marginBottom: "1.25rem" }}>
          The client will use these credentials to log into their portal and configure their own integrations.
        </p>
        <FormField label="Client email" required error={fieldErrors.email}>
          <FormInput
            value={form.email}
            onChange={(v) => setField("email", v)}
            type="text"
            placeholder="client@example.com"
          />
        </FormField>
        <FormField
          label="Initial password"
          required
          hint="Minimum 8 characters. Share this securely with the client — it is not recoverable after this page."
          error={fieldErrors.password}
        >
          <div style={{ display: "flex", gap: ".5rem" }}>
            <div style={{ flex: 1 }}>
              <FormInput
                value={form.password}
                onChange={(v) => setField("password", v)}
                type={showPassword ? "text" : "password"}
                placeholder="Set a strong password"
              />
            </div>
            <button
              className="portal-button portal-button--secondary"
              type="button"
              onClick={() => setShowPassword((v) => !v)}
            >
              {showPassword ? "Hide" : "Show"}
            </button>
            <button
              className="portal-button portal-button--secondary"
              type="button"
              onClick={() => {
                const pw = generateStrongPassword();
                setField("password", pw);
                setShowPassword(true);
              }}
            >
              Generate
            </button>
          </div>
        </FormField>
        {navButtons()}
      </Panel>
    );
  }

  function renderStep3() {
    return (
      <Panel title="3 — Review & Create">
        <div style={{ fontSize: ".87rem", color: "var(--text-2)", marginBottom: "1.5rem" }}>
          <div style={{ marginBottom: ".5rem" }}>
            <strong>Client name:</strong> {form.name.trim()}
          </div>
          <div style={{ marginBottom: ".5rem" }}>
            <strong>Company name:</strong> {form.companyName.trim()}
          </div>
          <div style={{ marginBottom: ".5rem" }}>
            <strong>Login email:</strong> {form.email.trim()}
          </div>
          <div>
            <strong>Password:</strong>{" "}
            <span style={{ fontFamily: "monospace" }}>{"•".repeat(Math.min(form.password.length, 16))}</span>
          </div>
        </div>

        <div style={{
          padding: ".75rem 1rem", borderRadius: 6, marginBottom: "1.25rem",
          background: "var(--surface-2)", border: "1px solid var(--border)",
          fontSize: ".82rem", color: "var(--text-2)",
        }}>
          After creation, the client logs in at <code>/login</code> and configures their own
          data source connectors from the <strong>Integrations</strong> page.
        </div>

        {saveError && (
          <div className="login-error" style={{ marginBottom: "1rem" }}>{saveError}</div>
        )}

        {navButtons({
          nextLabel: saving ? "Creating…" : "Create Client",
          onNext: handleProvision,
        })}
      </Panel>
    );
  }

  // ── Main render ───────────────────────────────────────────────────────────────

  if (step === 4 && provisionResult) {
    return (
      <AdminLayout>
        <div className="portal-page-grid">
          <PortalPageHeader
            eyebrow="Clients"
            title="Client Provisioned"
            subtitle="The client account has been created. Share the credentials below securely."
          />
          <div style={{ maxWidth: 600 }}>
            <SuccessPanel
              result={provisionResult}
              password={form.password}
              onDone={() => navigate("/admin/clients")}
            />
          </div>
        </div>
      </AdminLayout>
    );
  }

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Clients"
          title="Add Client"
          subtitle="Provision a new client tenant. The client configures their own data connectors after login."
          actions={
            <button
              className="portal-button portal-button--secondary"
              onClick={() => navigate("/admin/clients")}
            >
              Cancel
            </button>
          }
        />

        <div style={{ maxWidth: 600 }}>
          <StepBar current={step} />

          {step === 1 && renderStep1()}
          {step === 2 && renderStep2()}
          {step === 3 && renderStep3()}
        </div>
      </div>
    </AdminLayout>
  );
}
