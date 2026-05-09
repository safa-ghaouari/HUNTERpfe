// Central re-export for all API modules.
// Import individual modules for tree-shaking; import from here for convenience.

export { AUTH_STORAGE_KEY, registerLogoutHandler, default } from "./apiClient";

export { auth } from "./authApi";
export { clients } from "./clientsApi";
export { sources } from "./sourcesApi";
export { collections } from "./collectionsApi";
export { hunting, hunts } from "./huntsApi";
export { alerts } from "./alertsApi";
export { iocs } from "./iocsApi";
export { assets } from "./assetsApi";
export { reports } from "./reportsApi";
export { platform } from "./platformApi";
export { secureworks } from "./secureworksApi";
export { openvas } from "./openvasApi";
export { correlation, correlations, clientCorrelations } from "./correlationApi";
export { dashboards } from "./dashboardsApi";
export { sourceHealth } from "./sourceHealthApi";
export { notifications } from "./notificationsApi";
export { auditLogs } from "./auditApi";
export { redirection } from "./redirectionApi";

// New backend APIs
export { environments } from "./environmentsApi";
export { connectors } from "./connectorsApi";
export { vpn } from "./vpnApi";
export { health } from "./healthApi";
export { retention } from "./retentionApi";
export { mitre } from "./mitreApi";
export { sigma } from "./sigmaApi";
export { enrichment } from "./enrichmentApi";
