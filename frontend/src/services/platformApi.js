import api from "./apiClient";

export const platform = {
  health: () => api.get("/admin/platform/health"),
  observability: () => api.get("/admin/platform/observability"),
  status: (role) => api.get(role === "client" ? "/client/platform/status" : "/admin/platform/status"),
};
