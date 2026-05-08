import React, { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import AdminLayout from "../../../components/layouts/AdminLayout";
import {
  FormField, FormInput, FormSelect, LoadingState, Panel, PortalPageHeader,
} from "../../../components/PortalShell";
import { clients } from "../../../services/clientsApi";

const CONNECTION_TYPE_OPTS = [
  { value: "",           label: "None / direct" },
  { value: "wireguard",  label: "WireGuard VPN" },
];

export default function ClientEditPage() {
  const { clientId } = useParams();
  const navigate = useNavigate();

  const [loadError, setLoadError] = useState("");
  const [loading, setLoading]     = useState(true);

  const [name, setName]             = useState("");
  const [vpnIp, setVpnIp]           = useState("");
  const [connType, setConnType]     = useState("");
  const [openvasUrl, setOpenvasUrl] = useState("");
  const [swUrl, setSwUrl]           = useState("");

  const [saving, setSaving]         = useState(false);
  const [saveError, setSaveError]   = useState("");
  const [fieldErrors, setFieldErrors] = useState({});

  useEffect(() => {
    setLoading(true);
    clients.get(clientId)
      .then((r) => {
        const c = r.data;
        setName(c.name || "");
        setVpnIp(c.vpn_ip || "");
        setConnType(c.connection_type || "");
        setOpenvasUrl(c.openvas_url || "");
        setSwUrl(c.secureworks_url || "");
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

    const payload = { name: name.trim() };
    if (vpnIp.trim())       payload.vpn_ip         = vpnIp.trim();
    if (connType)            payload.connection_type = connType;
    if (openvasUrl.trim())   payload.openvas_url     = openvasUrl.trim();
    if (swUrl.trim())        payload.secureworks_url = swUrl.trim();

    try {
      await clients.update(clientId, payload);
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

          <Panel title="Basic information">
            <FormField label="Client name" required>
              <FormInput value={name} onChange={setName} placeholder="Acme Corp" />
              {fieldErrors.name && <div className="form-error">{fieldErrors.name}</div>}
            </FormField>

            <FormField label="Connection type">
              <FormSelect
                value={connType}
                onChange={setConnType}
                options={CONNECTION_TYPE_OPTS}
              />
            </FormField>

            <FormField label="VPN IP" hint="Client's IP address in the WireGuard tunnel.">
              <FormInput value={vpnIp} onChange={setVpnIp} placeholder="10.8.0.2" />
            </FormField>
          </Panel>

          <Panel title="Integration URLs" subtitle="Leave blank to keep existing values.">
            <FormField label="OpenVAS / Greenbone URL">
              <FormInput
                value={openvasUrl}
                onChange={setOpenvasUrl}
                placeholder="https://openvas.client.local:9390"
              />
            </FormField>
            <FormField label="Secureworks Taegis URL">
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
