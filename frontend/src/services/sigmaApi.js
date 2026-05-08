import api from "./apiClient";

export const sigma = {
  listRules: (params) => api.get("/admin/sigma/rules", { params }),
  getRule: (id) => api.get(`/admin/sigma/rules/${id}`),
  importRules: (data) => api.post("/admin/sigma/rules/import", data),
  runRule: (id, data) => api.post(`/admin/sigma/rules/${id}/run`, data),
  listResults: (params) => api.get("/admin/sigma/results", { params }),
};
