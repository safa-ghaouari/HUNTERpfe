import React from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../../contexts/AuthContext";
import PortalShell from "../PortalShell";

const ADMIN_NAV_ITEMS = [
  // Main
  { key: "dashboard",    label: "Overview",        icon: "dashboard",  section: "main" },
  // Operations
  { key: "clients",      label: "Clients",         icon: "clients",    section: "operations" },
  { key: "hunts",        label: "Hunts",           icon: "jobs",       section: "operations" },
  { key: "connectors",   label: "Connectors",      icon: "sources",    section: "operations",    path: "/admin/connectors/templates" },
  // Intelligence
  { key: "correlations", label: "Correlations",    icon: "jobs",       section: "intelligence" },
  { key: "alerts",       label: "Alerts",          icon: "alerts",     section: "intelligence" },
  { key: "mitre",        label: "MITRE ATT&CK",    icon: "platform",   section: "intelligence" },
  { key: "sigma",        label: "Sigma Rules",     icon: "jobs",       section: "intelligence",  path: "/admin/sigma/rules" },
  { key: "enrichment",   label: "Enrichment",      icon: "sources",    section: "intelligence",  path: "/admin/enrichment/providers" },
  { key: "reports",      label: "Reports",         icon: "reports",    section: "intelligence" },
  { key: "iocs",         label: "IoC Center",      icon: "iocs",       section: "intelligence" },
  // Legacy integrations
  { key: "launch",       label: "Launch Center",   icon: "launch",     section: "integrations" },
  { key: "sources",      label: "Sources",         icon: "sources",    section: "integrations" },
  { key: "secureworks",  label: "Secureworks XDR", icon: "sources",    section: "integrations" },
  { key: "openvas",      label: "OpenVAS",         icon: "sources",    section: "integrations" },
  // System
  { key: "platform",     label: "Platform Health", icon: "platform",   section: "system" },
  { key: "audit-logs",   label: "Audit Logs",      icon: "platform",   section: "system" },
  { key: "retention",    label: "Retention",       icon: "platform",   section: "system" },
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
    </PortalShell>
  );
}
