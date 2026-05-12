import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  FormField, FormInput, Panel, PortalPageHeader,
} from "../../../components/PortalShell";
import { clients } from "../../../services/clientsApi";

export default function ClientCreatePage() {
  const navigate = useNavigate();

  const [name, setName]           = useState("");
  const [description, setDesc]    = useState("");
  const [apiKey, setApiKey]       = useState("");

  const [saving, setSaving]       = useState(false);
  const [error, setError]         = useState("");
  const [fieldErrors, setFieldErrors] = useState({});

  async function handleSubmit(e) {
    e.preventDefault();
    const errs = {};
    if (!name.trim())   errs.name   = "Name is required.";
    if (!apiKey.trim()) errs.apiKey = "API key is required.";
    if (Object.keys(errs).length) { setFieldErrors(errs); return; }

    setSaving(true);
    setError("");
    setFieldErrors({});

    try {
      const r = await clients.create({
        name:        name.trim(),
        description: description.trim() || undefined,
        api_key:     apiKey.trim(),
      });
      navigate(`/admin/clients/${r.data.id}`, { replace: true });
    } catch (err) {
      const detail = err.response?.data?.detail;
      if (Array.isArray(detail)) {
        const errs = {};
        detail.forEach((d) => {
          const field = d.loc?.[d.loc.length - 1];
          if (field) errs[field] = d.msg;
        });
        setFieldErrors(errs);
      } else {
        setError(typeof detail === "string" ? detail : "Failed to create client.");
      }
    } finally {
      setSaving(false);
    }
  }

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Clients"
          title="New client"
          subtitle="Register a new tenant in HUNTER."
          actions={
            <button
              className="portal-button portal-button--secondary"
              onClick={() => navigate("/admin/clients")}
            >
              Cancel
            </button>
          }
        />

        <form onSubmit={handleSubmit} style={{ maxWidth: 640 }}>
          {error && (
            <div className="login-error" style={{ marginBottom: "1.25rem" }}>{error}</div>
          )}

          <Panel title="Client information">
            <FormField label="Client name" required>
              <FormInput value={name} onChange={setName} placeholder="Acme Corp" />
              {fieldErrors.name && <div className="form-error">{fieldErrors.name}</div>}
            </FormField>

            <FormField label="Description" hint="Optional — brief notes about this client.">
              <FormInput value={description} onChange={setDesc} placeholder="e.g. Financial sector client, mid-market" />
            </FormField>

            <FormField
              label="API key"
              required
              hint="Shared secret for client portal authentication. Stored in Vault — never returned in API responses."
            >
              <FormInput
                value={apiKey}
                onChange={setApiKey}
                placeholder="Paste or generate a strong random key"
                type="password"
              />
              {fieldErrors.apiKey && <div className="form-error">{fieldErrors.apiKey}</div>}
            </FormField>
          </Panel>

          <div style={{ display: "flex", gap: ".75rem", marginTop: ".5rem" }}>
            <button
              className="portal-button portal-button--primary"
              type="submit"
              disabled={saving}
            >
              {saving ? "Creating…" : "Create client"}
            </button>
            <button
              className="portal-button portal-button--secondary"
              type="button"
              onClick={() => navigate("/admin/clients")}
            >
              Cancel
            </button>
          </div>
        </form>
      </div>
    </AdminLayout>
  );
}
