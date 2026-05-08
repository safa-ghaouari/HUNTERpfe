import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";

import { AuthProvider, useAuth } from "./contexts/AuthContext";
import AdminRoute from "./components/routing/AdminRoute";
import ClientRoute from "./components/routing/ClientRoute";
import Login from "./pages/Login";
import Unauthorized from "./pages/Unauthorized";
import AdminPortal from "./pages/admin/Portal";
import ClientPortal from "./pages/client/Portal";

// Phase F2 — standalone admin pages
import AdminDashboardPage from "./pages/admin/AdminDashboardPage";
import ClientsPage        from "./pages/admin/clients/ClientsPage";
import ClientDetailPage   from "./pages/admin/clients/ClientDetailPage";
import ClientCreatePage   from "./pages/admin/clients/ClientCreatePage";
import ClientEditPage     from "./pages/admin/clients/ClientEditPage";

// Phase F3 — environments & connectors
import ClientEnvironmentsPage from "./pages/admin/environments/ClientEnvironmentsPage";
import EnvironmentDetailPage  from "./pages/admin/environments/EnvironmentDetailPage";
import ConnectorTemplatesPage from "./pages/admin/connectors/ConnectorTemplatesPage";
import ConnectorDetailPage    from "./pages/admin/connectors/ConnectorDetailPage";
import ConnectorWizardPage    from "./pages/admin/connectors/ConnectorWizardPage";

// Phase F4 — hunts
import HuntsPage       from "./pages/admin/hunts/HuntsPage";
import HuntCreatePage  from "./pages/admin/hunts/HuntCreatePage";
import HuntDetailPage  from "./pages/admin/hunts/HuntDetailPage";

// Phase F5 — correlations & alerts
import CorrelationsPage      from "./pages/admin/correlations/CorrelationsPage";
import CorrelationDetailPage from "./pages/admin/correlations/CorrelationDetailPage";
import AlertsPage            from "./pages/admin/alerts/AlertsPage";
import AlertDetailPage       from "./pages/admin/alerts/AlertDetailPage";
import ClientAlertsPage      from "./pages/client/ClientAlertsPage";
import ClientAlertDetailPage from "./pages/client/ClientAlertDetailPage";

function RoleRedirect() {
  const { isAuthenticated, role } = useAuth();

  if (!isAuthenticated) {
    return <Navigate to="/login" replace />;
  }

  if (role === "admin_soc") {
    return <Navigate to="/admin/dashboard" replace />;
  }

  if (role === "client") {
    return <Navigate to="/client/dashboard" replace />;
  }

  return <Navigate to="/login" replace />;
}

export default function App() {
  return (
    <BrowserRouter future={{ v7_relativeSplatPath: true, v7_startTransition: true }}>
      <AuthProvider>
        <Routes>
          <Route path="/" element={<RoleRedirect />} />
          <Route path="/login" element={<Login />} />
          <Route path="/unauthorized" element={<Unauthorized />} />

          {/* ── Standalone admin pages (F2) ─────────────────────────────── */}
          {/* More-specific routes are listed before the /:section catch-all */}

          <Route path="/admin/dashboard"
            element={<AdminRoute><AdminDashboardPage /></AdminRoute>}
          />

          {/* Client management — 3-segment paths (not caught by /:section) */}
          <Route path="/admin/clients/new"
            element={<AdminRoute><ClientCreatePage /></AdminRoute>}
          />
          <Route path="/admin/clients/:clientId/edit"
            element={<AdminRoute><ClientEditPage /></AdminRoute>}
          />
          <Route path="/admin/clients/:clientId"
            element={<AdminRoute><ClientDetailPage /></AdminRoute>}
          />
          <Route path="/admin/clients"
            element={<AdminRoute><ClientsPage /></AdminRoute>}
          />

          {/* F3 — Environment routes */}
          <Route path="/admin/clients/:clientId/environments"
            element={<AdminRoute><ClientEnvironmentsPage /></AdminRoute>}
          />
          <Route path="/admin/environments/:environmentId/connectors/new"
            element={<AdminRoute><ConnectorWizardPage /></AdminRoute>}
          />
          <Route path="/admin/environments/:environmentId"
            element={<AdminRoute><EnvironmentDetailPage /></AdminRoute>}
          />

          {/* F4 — Hunts (literal "new" beats :huntId in RRv6) */}
          <Route path="/admin/hunts/new"
            element={<AdminRoute><HuntCreatePage /></AdminRoute>}
          />
          <Route path="/admin/hunts/:huntId"
            element={<AdminRoute><HuntDetailPage /></AdminRoute>}
          />
          <Route path="/admin/hunts"
            element={<AdminRoute><HuntsPage /></AdminRoute>}
          />

          {/* F5 — Correlations */}
          <Route path="/admin/correlations/:correlationId"
            element={<AdminRoute><CorrelationDetailPage /></AdminRoute>}
          />
          <Route path="/admin/correlations"
            element={<AdminRoute><CorrelationsPage /></AdminRoute>}
          />

          {/* F5 — Alerts (literal path registered before /:section catch-all) */}
          <Route path="/admin/alerts/:alertId"
            element={<AdminRoute><AlertDetailPage /></AdminRoute>}
          />
          <Route path="/admin/alerts"
            element={<AdminRoute><AlertsPage /></AdminRoute>}
          />

          {/* F3 — Connector routes (literal "templates" beats :connectorId in RRv6) */}
          <Route path="/admin/connectors/templates"
            element={<AdminRoute><ConnectorTemplatesPage /></AdminRoute>}
          />
          <Route path="/admin/connectors/:connectorId"
            element={<AdminRoute><ConnectorDetailPage /></AdminRoute>}
          />

          {/* Convenience redirect for multi-segment legacy path */}
          <Route path="/admin/platform/health"
            element={<Navigate to="/admin/platform" replace />}
          />

          {/* Legacy catch-all — AdminPortal handles all remaining /admin/* sections */}
          <Route
            path="/admin/:section"
            element={
              <AdminRoute>
                <AdminPortal />
              </AdminRoute>
            }
          />
          <Route path="/admin" element={<Navigate to="/admin/dashboard" replace />} />

          {/* ── Client portal routes ─────────────────────────────────────── */}

          {/* F5 — Client alerts (literal paths before /:section catch-all) */}
          <Route path="/client/alerts/:alertId"
            element={<ClientRoute><ClientAlertDetailPage /></ClientRoute>}
          />
          <Route path="/client/alerts"
            element={<ClientRoute><ClientAlertsPage /></ClientRoute>}
          />

          <Route
            path="/client/:section"
            element={
              <ClientRoute>
                <ClientPortal />
              </ClientRoute>
            }
          />
          <Route path="/client" element={<Navigate to="/client/dashboard" replace />} />

          <Route path="*" element={<RoleRedirect />} />
        </Routes>
      </AuthProvider>
    </BrowserRouter>
  );
}
