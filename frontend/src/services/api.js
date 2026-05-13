// Backward-compatible aggregator.
// All existing import paths continue to work:
//   import api, { auth, clients, AUTH_STORAGE_KEY, ... } from "./services/api"
// New code should prefer importing from "./services/index" or individual modules.

export { AUTH_STORAGE_KEY, registerLogoutHandler } from "./apiClient";

export { auth } from "./authApi";
export { clients } from "./clientsApi";
export { sources } from "./sourcesApi";
export { collections } from "./collectionsApi";
export { hunting } from "./huntsApi";
export { alerts } from "./alertsApi";
export { iocs } from "./iocsApi";
export { assets } from "./assetsApi";
export { reports } from "./reportsApi";
export { platform } from "./platformApi";
export { correlation } from "./correlationApi";
export { dashboards } from "./dashboardsApi";
export { notifications } from "./notificationsApi";

export { default } from "./apiClient";
