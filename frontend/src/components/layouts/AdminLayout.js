import React from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../../contexts/AuthContext";
import PortalShell from "../PortalShell";

const ADMIN_NAV_ITEMS = [
  { key: "dashboard",    label: "Overview",       icon: "dashboard",  section: "main" },
  { key: "launch",       label: "Launch Center",  icon: "launch",     section: "main" },
  { key: "clients",      label: "Clients",        icon: "clients",    section: "operations" },
  { key: "sources",      label: "Sources",        icon: "sources",    section: "operations" },
  { key: "collections",  label: "Collections",    icon: "collections",section: "operations" },
  { key: "secureworks",  label: "Secureworks XDR",icon: "sources",    section: "integrations" },
  { key: "openvas",      label: "OpenVAS",        icon: "sources",    section: "integrations" },
  { key: "source_health",label: "Source Health",  icon: "platform",   section: "integrations" },
  { key: "jobs",         label: "Hunting Jobs",   icon: "jobs",       section: "intelligence" },
  { key: "iocs",         label: "IoC Center",     icon: "iocs",       section: "intelligence" },
  { key: "correlation",  label: "Correlation",    icon: "jobs",       section: "intelligence" },
  { key: "alerts",       label: "Alerts",         icon: "alerts",     section: "intelligence" },
  { key: "reports",      label: "Reports",        icon: "reports",    section: "intelligence" },
  { key: "redirection",  label: "Redirection",    icon: "alerts",     section: "response" },
  { key: "audit_logs",   label: "Audit Logs",     icon: "platform",   section: "system" },
  { key: "platform",     label: "Platform",       icon: "platform",   section: "system" },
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
      onNavigate={(key) => navigate(`/admin/${key}`)}
      onLogout={logout}
    >
      {children}
    </PortalShell>
  );
}
