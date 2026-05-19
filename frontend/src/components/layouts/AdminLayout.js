import React from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../../contexts/AuthContext";
import PortalShell from "../PortalShell";
import HunterAssistantWidget from "../hunter_assistant/HunterAssistantWidget";

const ADMIN_NAV_ITEMS = [
  // Main
  { key: "dashboard",    label: "Overview",        icon: "dashboard",  section: "main" },
  { key: "launch",       label: "Launch Center",   icon: "launch",     section: "main" },
  // Operations
  { key: "clients",      label: "Clients",         icon: "clients",    section: "operations" },
  { key: "hunts",        label: "Hunts",           icon: "jobs",       section: "operations" },
  { key: "collections",  label: "Collections",     icon: "iocs",       section: "operations" },
  // Intelligence
  { key: "correlations", label: "Correlations",    icon: "jobs",       section: "intelligence" },
  { key: "alerts",       label: "Alerts",          icon: "alerts",     section: "intelligence" },
  { key: "triage-rules", label: "Triage Rules",    icon: "alerts",     section: "intelligence",  path: "/admin/triage-rules" },
  { key: "enrichment",   label: "Enrichment",      icon: "sources",    section: "intelligence",  path: "/admin/enrichment/providers" },
  { key: "sigma",        label: "Sigma Rules",     icon: "search",     section: "intelligence",  path: "/admin/sigma" },
  { key: "reports",      label: "Reports",         icon: "reports",    section: "intelligence" },
  // System
  { key: "platform",     label: "Platform Health", icon: "platform",   section: "system" },
  { key: "audit",        label: "Audit Logs",      icon: "reports",    section: "system",       path: "/admin/audit" },
  { key: "settings",    label: "Settings",        icon: "sources",    section: "system" },
];

function deriveActiveKey(pathname) {
  // "/admin/clients/abc123" → "clients"
  // "/admin/dashboard" → "dashboard"
  const segments = pathname.split("/").filter(Boolean);
  return segments[1] || "dashboard";
}

export default function AdminLayout({ children }) {
  const navigate = useNavigate();
  const location = useLocation();
  const { role, user, logout } = useAuth();

  const activeKey = deriveActiveKey(location.pathname);

  return (
    <PortalShell
      title="Admin Portal"
      subtitle="SOC Administration"
      role={role}
      user={user}
      items={ADMIN_NAV_ITEMS}
      activeKey={activeKey}
      onNavigate={(key) => {
          const item = ADMIN_NAV_ITEMS.find((i) => i.key === key);
          navigate(item?.path || `/admin/${key}`);
        }}
      onLogout={logout}
    >
      {children}
      <HunterAssistantWidget />
    </PortalShell>
  );
}
