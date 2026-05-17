import React from "react";
import { useNavigate } from "react-router-dom";
import { motion } from "framer-motion";
import {
  ShieldCheck,
  Search,
  Database,
  Network,
  FileText,
  Activity,
  ArrowRight,
  Users,
  Radar,
  Plug,
  BarChart3,
  CheckCircle2,
} from "lucide-react";

import "./HunterLandingPage.css";

function BackgroundEffects() {
  return (
    <div className="hl-bg">
      <div className="hl-bg__gradient" />

      <motion.div
        animate={{ x: [0, 40, -20, 0], y: [0, -30, 20, 0] }}
        transition={{ duration: 18, repeat: Infinity, ease: "easeInOut" }}
        className="hl-blob"
        style={{
          top: "-96px",
          left: "-80px",
          width: 288,
          height: 288,
          background: "rgba(34,211,238,0.10)",
        }}
      />

      <motion.div
        animate={{ x: [0, -30, 20, 0], y: [0, 30, -20, 0] }}
        transition={{ duration: 22, repeat: Infinity, ease: "easeInOut" }}
        className="hl-blob"
        style={{
          top: "33%",
          right: "-100px",
          width: 320,
          height: 320,
          background: "rgba(59,130,246,0.10)",
        }}
      />

      <motion.div
        animate={{ x: [0, 20, -30, 0], y: [0, -20, 30, 0] }}
        transition={{ duration: 20, repeat: Infinity, ease: "easeInOut" }}
        className="hl-blob"
        style={{
          bottom: "-100px",
          left: "33%",
          width: 288,
          height: 288,
          background: "rgba(56,189,248,0.10)",
        }}
      />

      <div className="hl-bg__grid" />
      <div className="hl-bg__vignette" />
    </div>
  );
}

export default function HunterLandingPage() {
  const navigate = useNavigate();
  const goToLogin = () => navigate("/login");

  const services = [
    {
      icon: <Database size={24} />,
      title: "Threat Intelligence",
      text: "HUNTER collects and organizes threat information from external security sources.",
    },
    {
      icon: <Search size={24} />,
      title: "Threat Hunting",
      text: "The platform helps SOC analysts search for suspicious indicators inside client environments.",
    },
    {
      icon: <Radar size={24} />,
      title: "Correlation",
      text: "HUNTER compares external threats with internal security data to identify real risks.",
    },
    {
      icon: <FileText size={24} />,
      title: "Reporting",
      text: "Clear reports are generated to help analysts and clients understand threats and actions.",
    },
  ];

  const values = [
    "Automated security data collection",
    "Centralized threat analysis",
    "Client environment visibility",
    "Clear SOC reporting",
  ];

  return (
    <div className="hl-root">
      <BackgroundEffects />

      <header className="hl-header">
        <div className="hl-header__inner">
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <div className="hl-logo-mark">
              <ShieldCheck size={24} />
            </div>
            <div>
              <p style={{ margin: 0, fontSize: 18, fontWeight: 700, letterSpacing: "0.05em" }}>
                HUNTER
              </p>
              <p style={{ margin: 0, fontSize: 12, color: "#94a3b8" }}>
                Threat Hunting Platform
              </p>
            </div>
          </div>

          <nav className="hl-nav">
            <a href="#about">About</a>
            <a href="#services">Services</a>
            <a href="#platform">Platform</a>
            <a href="#users">Users</a>
          </nav>

          <button type="button" className="hl-btn hl-btn--primary" onClick={goToLogin}>
            Sign In
          </button>
        </div>
      </header>

      <main className="hl-main">
        {/* ── Hero ──────────────────────────────────────────────────────── */}
        <section id="about" className="hl-section hl-section--hero">
          <div className="hl-container hl-hero-grid">
            <motion.div
              initial={{ opacity: 0, y: 24 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.7 }}
            >
              <div className="hl-badge">
                <Activity size={16} />
                Proactive Cybersecurity Platform
              </div>

              <h1 className="hl-h1">Smarter threat hunting for modern SOC teams.</h1>

              <p className="hl-hero-lede">
                HUNTER is a cybersecurity platform that helps SOC analysts collect threat
                intelligence, connect to client security tools, detect suspicious indicators
                and generate clear reports.
              </p>

              <div className="hl-hero-actions">
                <button
                  type="button"
                  className="hl-btn hl-btn--primary hl-btn--primary-lg"
                  onClick={goToLogin}
                >
                  Sign In
                  <ArrowRight size={20} style={{ marginLeft: 8 }} />
                </button>
                <a href="#services" className="hl-btn hl-btn--outline">
                  Learn More
                </a>
              </div>
            </motion.div>

            <motion.div
              initial={{ opacity: 0, scale: 0.96 }}
              animate={{ opacity: 1, scale: 1 }}
              transition={{ duration: 0.7, delay: 0.15 }}
              className="hl-preview-wrap"
            >
              <div className="hl-preview-glow" />

              <div className="hl-preview">
                <div className="hl-preview__inner">
                  <div className="hl-preview__header">
                    <div>
                      <p style={{ margin: 0, fontSize: 14, color: "#94a3b8" }}>Platform Overview</p>
                      <p style={{ margin: 0, fontSize: 20, fontWeight: 700 }}>
                        HUNTER Security Hub
                      </p>
                    </div>
                    <span className="hl-pill hl-pill--ok">Active</span>
                  </div>

                  <div className="hl-list">
                    {values.map((value) => (
                      <div key={value} className="hl-list-row">
                        <CheckCircle2 size={20} color="#67e8f9" />
                        <p style={{ margin: 0, fontSize: 14, color: "#e2e8f0" }}>{value}</p>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </motion.div>
          </div>
        </section>

        {/* ── Services ──────────────────────────────────────────────────── */}
        <section id="services" className="hl-section">
          <div className="hl-container">
            <div style={{ marginBottom: 48, maxWidth: 720 }}>
              <p className="hl-section-eyebrow">Services</p>
              <h2 className="hl-section-title">What HUNTER provides</h2>
              <p className="hl-section-sub">
                A simple and centralized platform for threat intelligence, hunting,
                correlation and reporting.
              </p>
            </div>

            <div className="hl-services-grid">
              {services.map((service) => (
                <div key={service.title} className="hl-card">
                  <div className="hl-card__body">
                    <div className="hl-icon-tile">{service.icon}</div>
                    <h3 className="hl-card__title">{service.title}</h3>
                    <p className="hl-card__text">{service.text}</p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* ── Platform ──────────────────────────────────────────────────── */}
        <section id="platform" className="hl-section">
          <div className="hl-platform-panel">
            <div>
              <p className="hl-section-eyebrow">Platform</p>
              <h2 className="hl-section-title">One place for security visibility</h2>
              <p className="hl-section-sub">
                HUNTER connects external threat knowledge with the client&rsquo;s internal
                security environment. It gives SOC analysts a global view of possible
                threats, affected assets and recommended actions.
              </p>
            </div>

            <div className="hl-platform-list">
              <div className="hl-platform-row">
                <Plug size={24} color="#67e8f9" style={{ marginTop: 4, flexShrink: 0 }} />
                <div>
                  <h3 style={{ margin: 0, fontWeight: 700 }}>Tool Integration</h3>
                  <p style={{ margin: "8px 0 0", fontSize: 14, lineHeight: 1.6, color: "#cbd5e1" }}>
                    Connectors allow HUNTER to communicate with security tools used by clients.
                  </p>
                </div>
              </div>

              <div className="hl-platform-row">
                <Network size={24} color="#67e8f9" style={{ marginTop: 4, flexShrink: 0 }} />
                <div>
                  <h3 style={{ margin: 0, fontWeight: 700 }}>Client Data Context</h3>
                  <p style={{ margin: "8px 0 0", fontSize: 14, lineHeight: 1.6, color: "#cbd5e1" }}>
                    Internal alerts, logs and vulnerabilities help confirm whether a threat
                    is relevant.
                  </p>
                </div>
              </div>

              <div className="hl-platform-row">
                <BarChart3 size={24} color="#67e8f9" style={{ marginTop: 4, flexShrink: 0 }} />
                <div>
                  <h3 style={{ margin: 0, fontWeight: 700 }}>Decision Support</h3>
                  <p style={{ margin: "8px 0 0", fontSize: 14, lineHeight: 1.6, color: "#cbd5e1" }}>
                    The platform helps prioritize risks and present results in a clear way.
                  </p>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* ── Users ─────────────────────────────────────────────────────── */}
        <section id="users" className="hl-section">
          <div className="hl-container">
            <div className="hl-users-head">
              <p className="hl-section-eyebrow">Users</p>
              <h2 className="hl-section-title">Built for analysts and clients</h2>
            </div>

            <div className="hl-users-grid">
              <div className="hl-card">
                <div className="hl-card__body" style={{ padding: 32 }}>
                  <div className="hl-users-card-icon">
                    <ShieldCheck size={28} />
                  </div>
                  <h3 style={{ margin: 0, fontSize: 24, fontWeight: 700 }}>SOC Analyst</h3>
                  <p style={{ margin: "16px 0 0", lineHeight: 1.75, color: "#cbd5e1" }}>
                    Manages clients, launches hunts, follows alerts and prepares security
                    reports.
                  </p>
                </div>
              </div>

              <div className="hl-card">
                <div className="hl-card__body" style={{ padding: 32 }}>
                  <div className="hl-users-card-icon">
                    <Users size={28} />
                  </div>
                  <h3 style={{ margin: 0, fontSize: 24, fontWeight: 700 }}>Client</h3>
                  <p style={{ margin: "16px 0 0", lineHeight: 1.75, color: "#cbd5e1" }}>
                    Views the security situation, detected risks, affected assets and
                    recommended actions.
                  </p>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* ── CTA ───────────────────────────────────────────────────────── */}
        <section className="hl-section">
          <div className="hl-cta">
            <h2 className="hl-cta__title">
              Turn threat data into clear security decisions.
            </h2>
            <p className="hl-cta__sub">
              HUNTER helps SOC teams understand threats faster and communicate results
              more clearly.
            </p>
            <button
              type="button"
              className="hl-btn hl-btn--primary hl-btn--primary-lg hl-cta__btn"
              onClick={goToLogin}
            >
              Sign In
              <ArrowRight size={20} style={{ marginLeft: 8 }} />
            </button>
          </div>
        </section>
      </main>

      <footer className="hl-footer">
        <div className="hl-footer__inner">
          <p style={{ margin: 0 }}>© 2026 HUNTER. Threat Hunting Platform.</p>
          <p style={{ margin: 0 }}>
            Security visibility, hunting and reporting in one platform.
          </p>
        </div>
      </footer>
    </div>
  );
}
