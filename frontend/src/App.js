import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";

import { AuthProvider, useAuth } from "./contexts/AuthContext";
import { ToastProvider } from "./components/PortalShell";
import AdminRoute from "./components/routing/AdminRoute";
import ClientRoute from "./components/routing/ClientRoute";
import Login from "./pages/Login";
import HunterLandingPage from "./pages/HunterLandingPage";
import Unauthorized from "./pages/Unauthorized";
import AdminPortal from "./pages/admin/Portal";
import ClientPortal from "./pages/client/Portal";

// Phase F2 — standalone admin pages
import AdminDashboardPage from "./pages/admin/AdminDashboardPage";
import ClientsPage        from "./pages/admin/clients/ClientsPage";
import ClientDetailPage   from "./pages/admin/clients/ClientDetailPage";
import ClientCreatePage   from "./pages/admin/clients/ClientCreatePage";
import ClientEditPage     from "./pages/admin/clients/ClientEditPage";

// Phase F4 — hunts
import HuntsPage              from "./pages/admin/hunts/HuntsPage";
import HuntCreatePage         from "./pages/admin/hunts/HuntCreatePage";
import HuntDetailPage         from "./pages/admin/hunts/HuntDetailPage";
import HypothesisLibraryPage       from "./pages/admin/hunts/HypothesisLibraryPage";
import HuntHypothesisCreatePage   from "./pages/admin/hunts/HuntHypothesisCreatePage";

// Phase F5 — correlations & alerts
import CorrelationsPage      from "./pages/admin/correlations/CorrelationsPage";
import CorrelationDetailPage from "./pages/admin/correlations/CorrelationDetailPage";
import AlertsPage            from "./pages/admin/alerts/AlertsPage";
import AlertDetailPage       from "./pages/admin/alerts/AlertDetailPage";
import ClientAlertsPage      from "./pages/client/ClientAlertsPage";
import ClientAlertDetailPage from "./pages/client/ClientAlertDetailPage";

// Phase F7 — Reports
import ReportsPage           from "./pages/admin/reports/ReportsPage";
import ReportDetailPage      from "./pages/admin/reports/ReportDetailPage";
import ClientReportsPage     from "./pages/client/ClientReportsPage";
import ClientReportDetailPage from "./pages/client/ClientReportDetailPage";

// Phase F6 — Enrichment
import EnrichmentProvidersPage   from "./pages/admin/enrichment/EnrichmentProvidersPage";
import EnrichmentResultsPage     from "./pages/admin/enrichment/EnrichmentResultsPage";
import SigmaRulesPage            from "./pages/admin/sigma/SigmaRulesPage";

// Collections
import CollectionsPage           from "./pages/admin/collections/CollectionsPage";
import SourcesDataPage           from "./pages/admin/sources/SourcesDataPage";

// Launch Center
import HuntLaunchPage            from "./pages/admin/HuntLaunchPage";

// Phase F8 — Platform health, client features
import PlatformHealthPage        from "./pages/admin/platform/PlatformHealthPage";
import SettingsPage              from "./pages/admin/SettingsPage";

// Compliance — Audit logs
import AuditLogsPage             from "./pages/admin/audit/AuditLogsPage";
import ClientDashboardPage       from "./pages/client/ClientDashboardPage";
import ClientCorrelationsPage    from "./pages/client/ClientCorrelationsPage";
import ClientCorrelationDetailPage from "./pages/client/ClientCorrelationDetailPage";
import ClientIoCsPage            from "./pages/client/ClientIoCsPage";
import ClientAssetsPage          from "./pages/client/ClientAssetsPage";
import ClientRecommendationsPage from "./pages/client/ClientRecommendationsPage";
import ClientNotificationsPage   from "./pages/client/ClientNotificationsPage";
import ClientIntegrationsPage   from "./pages/client/ClientIntegrationsPage";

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

function RootRoute() {
  const { isAuthenticated, role } = useAuth();

  if (!isAuthenticated) {
    return <HunterLandingPage />;
  }

  if (role === "admin_soc") {
    return <Navigate to="/admin/dashboard" replace />;
  }

  if (role === "client") {
    return <Navigate to="/client/dashboard" replace />;
  }

  return <HunterLandingPage />;
}

export default function App() {
  return (
    <BrowserRouter future={{ v7_relativeSplatPath: true, v7_startTransition: true }}>
      <AuthProvider>
        <ToastProvider>
          <Routes>
          <Route path="/" element={<RootRoute />} />
          <Route path="/welcome" element={<HunterLandingPage />} />
          <Route path="/landing" element={<HunterLandingPage />} />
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

          {/* Connector configuration is owned by the client (/client/integrations).
              Analyst-side wizard / environment / connector-detail routes were removed
              in favor of the read-only Integrations tab on the client detail page. */}

          {/* Launch Center */}
          <Route path="/admin/launch"
            element={<AdminRoute><HuntLaunchPage /></AdminRoute>}
          />

          {/* F4 — Hunts (literal "new" beats :huntId in RRv6) */}
          <Route path="/admin/hunts/hypotheses"
            element={<AdminRoute><HypothesisLibraryPage /></AdminRoute>}
          />
          <Route path="/admin/hunts/hypotheses/new"
            element={<AdminRoute><HuntHypothesisCreatePage /></AdminRoute>}
          />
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

          {/* Triage Rules is now a tab inside /admin/alerts — preserve the
              legacy URL by redirecting to the right tab for backward compat. */}
          <Route path="/admin/triage-rules"
            element={<Navigate to="/admin/alerts?tab=triage-rules" replace />}
          />

          {/* F7 — Reports (detail before list; both before /:section catch-all) */}
          <Route path="/admin/reports/:reportId"
            element={<AdminRoute><ReportDetailPage /></AdminRoute>}
          />
          <Route path="/admin/reports"
            element={<AdminRoute><ReportsPage /></AdminRoute>}
          />

          {/* F6 — Enrichment */}
          <Route path="/admin/enrichment/providers"
            element={<AdminRoute><EnrichmentProvidersPage /></AdminRoute>}
          />
          <Route path="/admin/enrichment/results"
            element={<AdminRoute><EnrichmentResultsPage /></AdminRoute>}
          />

          {/* Detection engineering and MITRE exports */}
          <Route path="/admin/sigma"
            element={<AdminRoute><SigmaRulesPage /></AdminRoute>}
          />

          {/* F8 — Platform health */}
          <Route path="/admin/platform"
            element={<AdminRoute><PlatformHealthPage /></AdminRoute>}
          />

          {/* Convenience redirect for multi-segment legacy path */}
          <Route path="/admin/platform/health"
            element={<Navigate to="/admin/platform" replace />}
          />

          {/* Settings */}
          <Route path="/admin/settings"
            element={<AdminRoute><SettingsPage /></AdminRoute>}
          />

          {/* Compliance — Audit logs */}
          <Route path="/admin/audit"
            element={<AdminRoute><AuditLogsPage /></AdminRoute>}
          />

          {/* Collections */}
          <Route path="/admin/collections"
            element={<AdminRoute><CollectionsPage /></AdminRoute>}
          />

          {/* Sources Data */}
          <Route path="/admin/sources-data"
            element={<AdminRoute><SourcesDataPage /></AdminRoute>}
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

          {/* F8 — Client dashboard (literal path before /:section catch-all) */}
          <Route path="/client/dashboard"
            element={<ClientRoute><ClientDashboardPage /></ClientRoute>}
          />

          {/* F7 — Client reports (literal paths before /:section catch-all) */}
          <Route path="/client/reports/:reportId"
            element={<ClientRoute><ClientReportDetailPage /></ClientRoute>}
          />
          <Route path="/client/reports"
            element={<ClientRoute><ClientReportsPage /></ClientRoute>}
          />

          {/* F5 — Client alerts (literal paths before /:section catch-all) */}
          <Route path="/client/alerts/:alertId"
            element={<ClientRoute><ClientAlertDetailPage /></ClientRoute>}
          />
          <Route path="/client/alerts"
            element={<ClientRoute><ClientAlertsPage /></ClientRoute>}
          />

          {/* F8 — Client correlations, assets, recommendations */}
          <Route path="/client/correlations/:correlationId"
            element={<ClientRoute><ClientCorrelationDetailPage /></ClientRoute>}
          />
          <Route path="/client/correlations"
            element={<ClientRoute><ClientCorrelationsPage /></ClientRoute>}
          />
          <Route path="/client/iocs"
            element={<ClientRoute><ClientIoCsPage /></ClientRoute>}
          />
          <Route path="/client/assets"
            element={<ClientRoute><ClientAssetsPage /></ClientRoute>}
          />
          <Route path="/client/recommendations"
            element={<ClientRoute><ClientRecommendationsPage /></ClientRoute>}
          />
          <Route path="/client/notifications"
            element={<ClientRoute><ClientNotificationsPage /></ClientRoute>}
          />
          <Route path="/client/integrations"
            element={<ClientRoute><ClientIntegrationsPage /></ClientRoute>}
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
        </ToastProvider>
      </AuthProvider>
    </BrowserRouter>
  );
}
