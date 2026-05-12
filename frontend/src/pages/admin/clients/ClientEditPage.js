import React, { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  FormField, FormInput, LoadingState, Panel, PortalPageHeader,
} from "../../../components/PortalShell";
import { clients } from "../../../services/clientsApi";

export default function ClientEditPage() {
  const { clientId } = useParams();
  const navigate = useNavigate();

  const [loadError, setLoadError] = useState("");
  const [loading, setLoading]     = useState(true);

  const [name, setName]           = useState("");
  const [description, setDesc]    = useState("");

  const [saving, setSaving]       = useState(false);
  const [saveError, setSaveError] = useState("");
  const [fieldErrors, setFieldErrors] = useState({});

  useEffect(() => {
    setLoading(true);
    clients.get(clientId)
      .then((r) => {
        const c = r.data;
        setName(c.name || "");
        setDesc(c.description || "");
        setLoadError("");
      })
      .catch((e) => setLoadError(e.response?.data?.detail || "Client not found."))
      .finally(() => setLoading(false));
  }, [clientId]);

  async function handleSubmit(e) {
    e.preventDefault();
    if (!name.trim()) { setFieldErrors({ name: "Name is required." }); return; }

    setSaving(true);
    setSaveError("");
    setFieldErrors({});

    try {
      await clients.update(clientId, {
        name:        name.trim(),
        description: description.trim() || null,
      });
      navigate(`/admin/clients/${clientId}`, { replace: true });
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
        setSaveError(typeof detail === "string" ? detail : "Failed to save client.");
      }
    } finally {
      setSaving(false);
    }
  }

  if (loading) {
    return (
      <AdminLayout>
        <div className="portal-page-grid"><LoadingState /></div>
      </AdminLayout>
    );
  }

  if (loadError) {
    return (
      <AdminLayout>
        <div className="portal-page-grid">
          <div className="login-error">{loadError}</div>
          <button
            className="portal-button portal-button--secondary"
            style={{ marginTop: "1rem" }}
            onClick={() => navigate("/admin/clients")}
          >
            Back to clients
          </button>
        </div>
      </AdminLayout>
    );
  }

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="Clients"
          title={`Edit: ${name}`}
          subtitle={`Client ID: ${clientId}`}
          actions={
            <button
              className="portal-button portal-button--secondary"
              onClick={() => navigate(`/admin/clients/${clientId}`)}
            >
              Cancel
            </button>
          }
        />

        <form onSubmit={handleSubmit} style={{ maxWidth: 640 }}>
          {saveError && (
            <div className="login-error" style={{ marginBottom: "1.25rem" }}>{saveError}</div>
          )}

          <Panel title="Client information">
            <FormField label="Client name" required>
              <FormInput value={name} onChange={setName} placeholder="Acme Corp" />
              {fieldErrors.name && <div className="form-error">{fieldErrors.name}</div>}
            </FormField>

            <FormField label="Description" hint="Optional — brief notes about this client.">
              <FormInput value={description} onChange={setDesc} placeholder="e.g. Financial sector client, mid-market" />
            </FormField>
          </Panel>

          <div style={{ display: "flex", gap: ".75rem", marginTop: ".5rem" }}>
            <button
              className="portal-button portal-button--primary"
              type="submit"
              disabled={saving}
            >
              {saving ? "Saving…" : "Save changes"}
            </button>
            <button
              className="portal-button portal-button--secondary"
              type="button"
              onClick={() => navigate(`/admin/clients/${clientId}`)}
            >
              Cancel
            </button>
          </div>
        </form>
      </div>
    </AdminLayout>
  );
}
