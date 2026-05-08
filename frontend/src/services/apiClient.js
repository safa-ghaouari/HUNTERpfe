import axios from "axios";

export const AUTH_STORAGE_KEY = "hunter_auth_state";

let logoutHandler = null;
export function registerLogoutHandler(handler) { logoutHandler = handler; }

function resolveApiBaseUrl() {
  const configuredBaseUrl = process.env.REACT_APP_API_URL || "/api";

  if (typeof window === "undefined") {
    return configuredBaseUrl;
  }

  if (/^https?:\/\//i.test(configuredBaseUrl)) {
    return configuredBaseUrl;
  }

  if (window.location.port === "3000" && configuredBaseUrl.startsWith("/")) {
    return `${window.location.protocol}//${window.location.hostname}${configuredBaseUrl}`;
  }

  return configuredBaseUrl;
}

const apiClient = axios.create({
  baseURL: resolveApiBaseUrl(),
  headers: { "Content-Type": "application/json" },
});

apiClient.interceptors.request.use((config) => {
  const stored = window.localStorage.getItem(AUTH_STORAGE_KEY);
  if (stored) {
    try {
      const parsed = JSON.parse(stored);
      if (parsed.token) config.headers.Authorization = `Bearer ${parsed.token}`;
    } catch { window.localStorage.removeItem(AUTH_STORAGE_KEY); }
  }
  return config;
}, (err) => Promise.reject(err));

apiClient.interceptors.response.use(
  (res) => res,
  (err) => {
    const isAuthEndpoint = err.config?.url?.includes("/auth/");
    if (err.response?.status === 401 && !isAuthEndpoint && typeof logoutHandler === "function") {
      logoutHandler();
    }
    return Promise.reject(err);
  }
);

export default apiClient;
