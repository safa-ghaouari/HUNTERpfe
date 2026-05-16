import React from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../../contexts/AuthContext";
import PortalShell from "../PortalShell";

const CLIENT_NAV_ITEMS = [
  { key: "dashboard",       label: "Overview",       icon: "dashboard", section: "main" },
  { key: "alerts",          label: "My Alerts",      icon: "alerts",    section: "main" },
  { key: "correlations",    label: "Correlations",   icon: "jobs",      section: "main" },
  { key: "reports",         label: "Reports",        icon: "reports",   section: "main" },
  { key: "recommendations", label: "Recommendations",icon: "platform",  section: "main" },
  { key: "iocs",            label: "Threat Intel",   icon: "iocs",      section: "main" },
  { key: "assets",          label: "Assets",         icon: "platform",  section: "main" },
  { key: "notifications",   label: "Notifications",  icon: "bell",      section: "main" },
  { key: "integrations",   label: "Integrations",   icon: "connectors", section: "settings" },
];

function deriveActiveKey(pathname) {
  const segments = pathname.split("/").filter(Boolean);
  return segments[1] || "dashboard";
}

export default function ClientLayout({ children }) {
  const navigate = useNavigate();
  const location = useLocation();
  const { role, user, logout } = useAuth();

  const activeKey = deriveActiveKey(location.pathname);

  return (
    <PortalShell
      title="Client Portal"
      subtitle="Security Dashboard"
      role={role}
      user={user}
      items={CLIENT_NAV_ITEMS}
      activeKey={activeKey}
      onNavigate={(key) => navigate(`/client/${key}`)}
      onLogout={logout}
    >
      {children}
    </PortalShell>
  );
}
