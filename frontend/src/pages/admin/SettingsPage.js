import React, { useCallback, useEffect, useState } from "react";
import AdminLayout from "../../components/layouts/AdminLayout";
import {
  FormField, FormInput, LoadingState, Panel, PortalPageHeader, useToast,
} from "../../components/PortalShell";
import { useAuth } from "../../contexts/AuthContext";
import { auth } from "../../services/authApi";
import { AUTH_STORAGE_KEY } from "../../services/apiClient";

function roleLabel(role) {
  if (role === "admin_soc") return "SOC Administrator";
  if (role === "client")    return "Client";
  return role;
}

function InfoRow({ label, value, mono }) {
  return (
    <div style={{
      display: "flex", alignItems: "flex-start", gap: "1rem",
      padding: ".65rem 0", borderBottom: "1px solid var(--border)",
    }}>
      <div style={{ width: 160, flexShrink: 0, fontSize: ".8rem", fontWeight: 600, color: "var(--text-2)", paddingTop: ".1rem" }}>
        {label}
      </div>
      <div style={{ flex: 1, fontSize: ".88rem", color: "var(--text-1)", fontFamily: mono ? "monospace" : "inherit", wordBreak: "break-all" }}>
        {value ?? "—"}
      </div>
    </div>
  );
}

// ── Account Info panel ────────────────────────────────────────────────────────
function AccountPanel({ profile }) {
  return (
    <Panel title="Account Information">
      <div style={{ display: "flex", flexDirection: "column" }}>
        <InfoRow label="Email"        value={profile.email} />
        <InfoRow label="Role"         value={roleLabel(profile.role)} />
        {profile.client_name && (
          <InfoRow label="Organisation" value={profile.client_name} />
        )}
        <InfoRow label="User ID"      value={profile.id}         mono />
        {profile.client_id && (
          <InfoRow label="Client ID"  value={profile.client_id}  mono />
        )}
        <InfoRow label="Status"       value={profile.is_active ? "Active" : "Inactive"} />
        <InfoRow label="Member since" value={new Date(profile.created_at).toLocaleDateString("en-GB", { year: "numeric", month: "long", day: "numeric" })} />
      </div>
    </Panel>
  );
}

// ── Token panel ───────────────────────────────────────────────────────────────
function TokenPanel({ token }) {
  const toast = useToast();
  const [visible, setVisible] = useState(false);

  const masked = token
    ? token.slice(0, 20) + "••••••••••••••••••••••••••••••••••••••••••••••••"
    : "—";

  const copy = () => {
    navigator.clipboard.writeText(token).then(() => toast("Token copied to clipboard.", "success"));
  };

  // Decode expiry from JWT payload
  let expiresAt = null;
  try {
    const payload = JSON.parse(atob(token.split(".")[1]));
    if (payload.exp) expiresAt = new Date(payload.exp * 1000).toLocaleString();
  } catch { /* ignore */ }

  return (
    <Panel title="Session Token">
      <div style={{ display: "flex", flexDirection: "column", gap: ".75rem" }}>
        <div style={{ fontSize: ".82rem", color: "var(--text-2)", lineHeight: 1.5 }}>
          This is your current Bearer token. It is used to authenticate all API requests.
          Keep it confidential — never share it publicly.
        </div>

        <div style={{
          background: "var(--bg-input)", border: "1px solid var(--border-md)",
          borderRadius: 8, padding: ".7rem 1rem",
          fontFamily: "monospace", fontSize: ".78rem", color: "var(--text-1)",
          wordBreak: "break-all", lineHeight: 1.6,
        }}>
          {visible ? token : masked}
        </div>

        <div style={{ display: "flex", gap: ".5rem", flexWrap: "wrap" }}>
          <button
            className="portal-button portal-button--secondary portal-button--sm"
            onClick={() => setVisible((v) => !v)}
          >
            {visible ? "Hide token" : "Reveal token"}
          </button>
          <button
            className="portal-button portal-button--secondary portal-button--sm"
            onClick={copy}
          >
            Copy token
          </button>
        </div>

        {expiresAt && (
          <div style={{ fontSize: ".76rem", color: "var(--text-2)" }}>
            Expires: <strong style={{ color: "var(--text-1)" }}>{expiresAt}</strong>
          </div>
        )}
      </div>
    </Panel>
  );
}

// ── Change password panel ─────────────────────────────────────────────────────
function ChangePasswordPanel() {
  const toast = useToast();
  const [current,  setCurrent]  = useState("");
  const [next,     setNext]     = useState("");
  const [confirm,  setConfirm]  = useState("");
  const [saving,   setSaving]   = useState(false);
  const [error,    setError]    = useState("");
  const [success,  setSuccess]  = useState("");

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError(""); setSuccess("");
    if (next.length < 8)          { setError("New password must be at least 8 characters."); return; }
    if (next !== confirm)         { setError("New passwords do not match."); return; }
    if (next === current)         { setError("New password must differ from the current password."); return; }

    setSaving(true);
    try {
      await auth.changePassword(current, next);
      setSuccess("Password updated successfully.");
      toast("Password updated.", "success");
      setCurrent(""); setNext(""); setConfirm("");
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to update password.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <Panel title="Change Password">
      <form onSubmit={handleSubmit} style={{ maxWidth: 420, display: "flex", flexDirection: "column", gap: ".1rem" }}>
        {error   && <div className="login-error" style={{ marginBottom: ".5rem" }}>{error}</div>}
        {success && (
          <div style={{
            marginBottom: ".5rem", padding: ".6rem .9rem", borderRadius: 7,
            background: "rgba(0,212,160,0.08)", border: "1px solid rgba(0,212,160,0.42)",
            color: "#00d4a0", fontSize: ".84rem", fontWeight: 600,
          }}>
            {success}
          </div>
        )}

        <FormField label="Current password" required>
          <FormInput
            type="password"
            value={current}
            onChange={setCurrent}
            placeholder="Enter current password"
          />
        </FormField>

        <FormField label="New password" required hint="Minimum 8 characters">
          <FormInput
            type="password"
            value={next}
            onChange={setNext}
            placeholder="Enter new password"
          />
        </FormField>

        <FormField label="Confirm new password" required>
          <FormInput
            type="password"
            value={confirm}
            onChange={setConfirm}
            placeholder="Repeat new password"
          />
        </FormField>

        <div style={{ marginTop: ".75rem" }}>
          <button
            type="submit"
            className="portal-button portal-button--primary"
            disabled={saving || !current || !next || !confirm}
          >
            {saving ? "Updating…" : "Update password"}
          </button>
        </div>
      </form>
    </Panel>
  );
}

// ── Page ──────────────────────────────────────────────────────────────────────
export default function SettingsPage() {
  const { token } = useAuth();
  const [profile, setProfile] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error,   setError]   = useState("");

  const load = useCallback(() => {
    setLoading(true);
    auth.me()
      .then((r) => { setProfile(r.data); setError(""); })
      .catch((e) => setError(e.response?.data?.detail || "Failed to load profile."))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => { load(); }, [load]);

  return (
    <AdminLayout>
      <div className="portal-page-grid">
        <PortalPageHeader
          eyebrow="System"
          title="Settings"
          subtitle="Manage your account, credentials, and session"
        />

        {loading ? <LoadingState /> : error ? (
          <div style={{
            padding: "1rem 1.25rem", borderRadius: 10,
            background: "rgba(255,77,114,0.08)", border: "1px solid rgba(255,77,114,0.42)",
            color: "#ff4d72", fontWeight: 600, fontSize: ".88rem",
          }}>
            {error}
          </div>
        ) : (
          <>
            {profile && <AccountPanel profile={profile} />}
            {token    && <TokenPanel  token={token} />}
            <ChangePasswordPanel />
          </>
        )}
      </div>
    </AdminLayout>
  );
}
