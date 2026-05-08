import api from "./apiClient";

export const retention = {
  getSettings: () => api.get("/admin/retention/settings"),
  updateSettings: (data) => api.patch("/admin/retention/settings", data),
  runNow: () => api.post("/admin/retention/run"),
};
