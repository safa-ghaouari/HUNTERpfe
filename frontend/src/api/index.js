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
export { correlation, correlations, clientCorrelations } from "./correlationApi";
export { dashboards } from "./dashboardsApi";
export { notifications } from "./notificationsApi";

// New backend APIs
export { environments } from "./environmentsApi";
export { connectors } from "./connectorsApi";
export { health } from "./healthApi";
export { enrichment } from "./enrichmentApi";
export { audit } from "./auditApi";
export { sigma } from "./sigmaApi";
export { sourceHealth } from "./sourceHealthApi";
export { sourceData } from "./sourceDataApi";
export { hunterChat } from "./hunterChatApi";
