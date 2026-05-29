import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { motion } from "framer-motion";
import {
  Mail,
  Lock,
  Eye,
  EyeOff,
  ArrowRight,
  Activity,
  CheckCircle2,
} from "lucide-react";

import { useAuth } from "../contexts/AuthContext";
import "./Login.css";

function BackgroundEffects() {
  return (
    <div className="hs-bg">
      <div className="hs-bg__gradient" />

      <motion.div
        animate={{ x: [0, 55, -25, 0], y: [0, -35, 35, 0], scale: [1, 1.1, 0.95, 1] }}
        transition={{ duration: 22, repeat: Infinity, ease: "easeInOut" }}
        className="hs-blob"
        style={{
          top: "-96px",
          left: "-90px",
          width: 384,
          height: 384,
          background: "rgba(6,182,212,0.10)",
          filter: "blur(100px)",
        }}
      />

      <motion.div
        animate={{ x: [0, -45, 35, 0], y: [0, 45, -30, 0], scale: [1, 0.9, 1.1, 1] }}
        transition={{ duration: 26, repeat: Infinity, ease: "easeInOut" }}
        className="hs-blob"
        style={{
          top: "33%",
          right: "-110px",
          width: 384,
          height: 384,
          background: "rgba(37,99,235,0.10)",
          filter: "blur(120px)",
        }}
      />

      <div className="hs-bg__grid" />
      <div className="hs-bg__vignette" />
    </div>
  );
}

export default function Login() {
  const navigate = useNavigate();
  const { isAuthenticated, role, login } = useAuth();

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [remember, setRemember] = useState(false);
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
      navigate(
        user.role === "admin_soc" ? "/admin/dashboard" : "/client/dashboard",
        { replace: true }
      );
    } catch (requestError) {
      setError(
        requestError.response?.data?.detail ??
          "Authentication failed. Please try again."
      );
    } finally {
      setIsSubmitting(false);
    }
  }

  return (
    <div className="hs-root">
      <BackgroundEffects />

      <header className="hs-header">
        <div className="hs-header__inner">
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <img className="hs-logo-mark" src="/logo.png" alt="HUNTER" />
            <div>
              <p style={{ margin: 0, fontSize: 18, fontWeight: 700, letterSpacing: "0.05em" }}>
                HUNTER
              </p>
              <p style={{ margin: 0, fontSize: 12, color: "#94a3b8" }}>
                Threat Hunting Platform
              </p>
            </div>
          </div>

          <button
            type="button"
            className="hs-btn hs-btn--outline"
            onClick={() => navigate("/")}
          >
            Back to Home
          </button>
        </div>
      </header>

      <main className="hs-main">
        <div className="hs-grid">
          {/* ── Left column (visible on lg+) ───────────────────────────── */}
          <motion.div
            initial={{ opacity: 0, y: 24 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.7 }}
            className="hs-left"
          >
            <div className="hs-badge">
              <Activity size={16} color="#22d3ee" />
              Secure Access Portal
            </div>

            <h1 className="hs-h1">Access your security workspace.</h1>

            <p className="hs-lede">
              Sign in to manage threat hunting operations, follow detected risks
              and access clear security reports.
            </p>

            <div className="hs-points">
              <div className="hs-point">
                <CheckCircle2 size={24} color="#67e8f9" />
                <p style={{ margin: 0, color: "#e2e8f0" }}>
                  Centralized SOC analyst dashboard
                </p>
              </div>
              <div className="hs-point">
                <CheckCircle2 size={24} color="#67e8f9" />
                <p style={{ margin: 0, color: "#e2e8f0" }}>
                  Client security visibility and reports
                </p>
              </div>
              <div className="hs-point">
                <CheckCircle2 size={24} color="#67e8f9" />
                <p style={{ margin: 0, color: "#e2e8f0" }}>
                  Secure access to HUNTER services
                </p>
              </div>
            </div>
          </motion.div>

          {/* ── Right column: sign-in card ─────────────────────────────── */}
          <motion.div
            initial={{ opacity: 0, scale: 0.96 }}
            animate={{ opacity: 1, scale: 1 }}
            transition={{ duration: 0.7, delay: 0.1 }}
            className="hs-card-wrap"
          >
            <div className="hs-card-glow" />

            <div className="hs-card">
              <div className="hs-card__body">
                <div className="hs-card-header">
                  <div className="hs-card-icon">
                    <img src="/logo.png" alt="HUNTER" style={{ width: 52, height: 52, objectFit: "contain" }} />
                  </div>
                  <h2 className="hs-card-title">Sign in to HUNTER</h2>
                  <p className="hs-card-sub">Enter your credentials to continue</p>
                </div>

                {error ? <div className="hs-error">{error}</div> : null}

                <form className="hs-form" onSubmit={handleSubmit}>
                  <div className="hs-field">
                    <label className="hs-label" htmlFor="hs-email">
                      Email address
                    </label>
                    <div className="hs-input-row">
                      <Mail size={20} color="#94a3b8" />
                      <input
                        id="hs-email"
                        className="hs-input"
                        type="email"
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        autoComplete="email"
                        placeholder="name@company.com"
                        required
                      />
                    </div>
                  </div>

                  <div className="hs-field">
                    <div className="hs-field-header">
                      <label className="hs-label" htmlFor="hs-password" style={{ margin: 0 }}>
                        Password
                      </label>
                      <button type="button" className="hs-forgot">
                        Managed by SOC
                      </button>
                    </div>

                    <div className="hs-input-row">
                      <Lock size={20} color="#94a3b8" />
                      <input
                        id="hs-password"
                        className="hs-input"
                        type={showPassword ? "text" : "password"}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        autoComplete="current-password"
                        placeholder="Enter your password"
                        required
                      />
                      <button
                        type="button"
                        className="hs-icon-btn"
                        onClick={() => setShowPassword((v) => !v)}
                        aria-label={showPassword ? "Hide password" : "Show password"}
                      >
                        {showPassword ? <EyeOff size={20} /> : <Eye size={20} />}
                      </button>
                    </div>
                  </div>

                  <div className="hs-row">
                    <label className="hs-checkbox">
                      <input
                        type="checkbox"
                        checked={remember}
                        onChange={(e) => setRemember(e.target.checked)}
                      />
                      Remember me
                    </label>
                  </div>

                  <button
                    type="submit"
                    className="hs-btn hs-btn--primary"
                    disabled={isSubmitting}
                  >
                    {isSubmitting ? "Signing in..." : "Sign In"}
                    {!isSubmitting && (
                      <ArrowRight size={20} style={{ marginLeft: 8 }} />
                    )}
                  </button>
                </form>

                <div className="hs-note">
                  Access is reserved for authorized SOC analysts and registered
                  clients.
                </div>
              </div>
            </div>
          </motion.div>
        </div>
      </main>
    </div>
  );
}
