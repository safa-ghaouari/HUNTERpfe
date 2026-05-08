import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";

import { useAuth } from "../contexts/AuthContext";

const PREVIEW_CREDENTIALS = [
  {
    role: "SOC Admin",
    email: "soc.admin@hunter.local",
    password: "1vjO-JwFjj3GVSRPN5gkwP3dhVjeVChJ",
  },
  {
    role: "Client",
    email: "client.preview@hunter.local",
    password: "VqT98qoCF7SfZoZ9Xo1cJUQyJVCtw0NB",
  },
];

export default function Login() {
  const navigate = useNavigate();
  const { isAuthenticated, role, login } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState("");
  const [isSubmitting, setIsSubmitting] = useState(false);

  useEffect(() => {
    if (!isAuthenticated) {
      return;
    }

    if (role === "admin_soc") {
      navigate("/admin/dashboard", { replace: true });
      return;
    }

    if (role === "client") {
      navigate("/client/dashboard", { replace: true });
    }
  }, [isAuthenticated, navigate, role]);

  async function handleSubmit(event) {
    event.preventDefault();
    setError("");
    setIsSubmitting(true);

    try {
      const user = await login(email, password);
      navigate(user.role === "admin_soc" ? "/admin/dashboard" : "/client/dashboard", {
        replace: true,
      });
    } catch (requestError) {
      setError(
        requestError.response?.data?.detail ?? "Authentication failed. Please try again."
      );
    } finally {
      setIsSubmitting(false);
    }
  }

  function usePreviewCredential(account) {
    setEmail(account.email);
    setPassword(account.password);
    setError("");
  }

  return (
    <div className="login-shell">
      <section className="login-left">
        <div className="login-left-content">
          <div className="login-logo">H</div>
          <div className="login-tagline">Threat Intelligence Operations</div>
          <h1 className="login-brand">HUNTER</h1>
          <p className="login-desc">
            Multi-tenant threat intelligence workspace for collection, hunting,
            correlation, alerting, and executive reporting.
          </p>

          <div className="login-stats">
            <div className="login-stat">
              <div className="login-stat__value">24/7</div>
              <div className="login-stat__label">SOC coverage</div>
            </div>
            <div className="login-stat">
              <div className="login-stat__value">RBAC</div>
              <div className="login-stat__label">Scoped access</div>
            </div>
            <div className="login-stat">
              <div className="login-stat__value">Live</div>
              <div className="login-stat__label">Hunt operations</div>
            </div>
          </div>

          <div className="login-version">Threat Intelligence Operations Platform</div>
        </div>
      </section>

      <section className="login-right">
        <div className="login-form-wrap">
          <div className="portal-eyebrow">Secure Access</div>
          <h2 className="login-form-title">Sign in</h2>
          <p className="login-form-sub">
            Use your real HUNTER account. Authentication is wired to the live backend.
          </p>

          {error ? <div className="login-error">{error}</div> : null}

          <form onSubmit={handleSubmit}>
            <div className="login-field">
              <label className="login-label" htmlFor="login-email">
                Email address
              </label>
              <input
                id="login-email"
                className="login-input"
                type="email"
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                autoComplete="email"
                placeholder="you@company.com"
                required
              />
            </div>

            <div className="login-field">
              <div className="login-field-header">
                <label className="login-label" htmlFor="login-password">
                  Password
                </label>
                <button className="login-forgot" type="button">
                  Managed by SOC
                </button>
              </div>

              <div className="login-input-row">
                <input
                  id="login-password"
                  className="login-input"
                  type={showPassword ? "text" : "password"}
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                  autoComplete="current-password"
                  placeholder="Enter your password"
                  required
                />
                <button
                  className="login-show-btn"
                  type="button"
                  onClick={() => setShowPassword((current) => !current)}
                >
                  {showPassword ? "HIDE" : "SHOW"}
                </button>
              </div>
            </div>

            <button className="login-submit-btn" type="submit" disabled={isSubmitting}>
              {isSubmitting ? "Signing in..." : "Sign in"}
            </button>
          </form>

          <div className="login-footer-note">
            Protected by RBAC | TLS | audit logging
          </div>

          {process.env.NODE_ENV !== "production" && (
            <div className="login-preview" aria-label="Preview credentials">
              <div className="login-preview__header">Preview credentials</div>
              <div className="login-preview__row">
                {PREVIEW_CREDENTIALS.map((account) => (
                  <button
                    key={account.email}
                    className="login-preview__btn"
                    type="button"
                    onClick={() => usePreviewCredential(account)}
                  >
                    <span className="login-preview__role">{account.role}</span>
                    <span className="login-preview__email">{account.email}</span>
                  </button>
                ))}
              </div>
            </div>
          )}

        </div>
      </section>
    </div>
  );
}
