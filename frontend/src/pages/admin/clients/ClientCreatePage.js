import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  FormField, FormInput, FormSelect, Panel, PortalPageHeader,
} from "../../../components/PortalShell";
import { clients } from "../../../services/clientsApi";

const CONNECTION_TYPE_OPTS = [
  { value: "",           label: "None / direct" },
  { value: "wireguard",  label: "WireGuard VPN" },
];

function FieldError({ msg }) {
  if (!msg) return null;
  return <div className="form-error">{msg}</div>;
}

export default function ClientCreatePage() {
  const navigate = useNavigate();

  const [name, setName]               = useState("");
  const [apiKey, setApiKey]           = useState("");
  const [vpnIp, setVpnIp]             = useState("");
  const [connType, setConnType]       = useState("");
  const [openvasUrl, setOpenvasUrl]   = useState("");
  const [swUrl, setSwUrl]             = useState("");

  const [saving, setSaving]   = useState(false);
  const [error, setError]     = useState("");
  const [fieldErrors, setFieldErrors] = useState({});

  function validate() {
    const errs = {};
    if (!name.trim()) errs.name = "Name is required.";
    if (!apiKey.trim()) errs.apiKey = "API key is required.";
    return errs;
  }

  async function handleSubmit(e) {
    e.preventDefault();
    const errs = validate();
    if (Object.keys(errs).length) { setFieldErrors(errs); return; }

    setSaving(true);
    setError("");
    setFieldErrors({});

    const payload = {
      name: name.trim(),
      api_key: apiKey.trim(),
    };
    if (vpnIp.trim())       payload.vpn_ip          = vpnIp.trim();
    if (connType)           payload.connection_type  = connType;
    if (openvasUrl.trim())  payload.openvas_url      = openvasUrl.trim();
    if (swUrl.trim())       payload.secureworks_url  = swUrl.trim();

    try {
      const r = await clients.create(payload);
      navigate(`/admin/clients/${r.data.id}`, { replace: true });
    } catch (err) {
      const detail = err.response?.data?.detail;
      if (Array.isArray(detail)) {
        // Pydantic validation error list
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

          <Panel title="Basic information">
            <FormField label="Client name" required error={fieldErrors.name}>
              <FormInput
                value={name}
                onChange={setName}
                placeholder="Acme Corp"
              />
              <FieldError msg={fieldErrors.name} />
            </FormField>

            <FormField
              label="API key"
              required
              hint="Shared secret the client uses to authenticate against the ingestion API. Stored in Vault — never returned in responses."
              error={fieldErrors.apiKey || fieldErrors.api_key}
            >
              <FormInput
                value={apiKey}
                onChange={setApiKey}
                placeholder="Paste or generate a strong random key"
                type="password"
              />
              <FieldError msg={fieldErrors.apiKey || fieldErrors.api_key} />
            </FormField>

            <FormField label="Connection type" hint="How HUNTER connects to the client environment.">
              <FormSelect
                value={connType}
                onChange={setConnType}
                options={CONNECTION_TYPE_OPTS}
              />
            </FormField>

            <FormField label="VPN IP" hint="Client's IP address in the WireGuard tunnel (e.g. 10.8.0.2).">
              <FormInput
                value={vpnIp}
                onChange={setVpnIp}
                placeholder="10.8.0.2"
              />
            </FormField>
          </Panel>

          <Panel title="Integration URLs" subtitle="Optional — configure connector-specific base URLs here or in the connector settings.">
            <FormField label="OpenVAS / Greenbone URL">
              <FormInput
                value={openvasUrl}
                onChange={setOpenvasUrl}
                placeholder="https://openvas.client.local:9390"
              />
            </FormField>
            <FormField label="Secureworks Taegis URL" hint="Leave blank to use the default Taegis endpoint.">
              <FormInput
                value={swUrl}
                onChange={setSwUrl}
                placeholder="https://api.taegis.secureworks.com"
              />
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
