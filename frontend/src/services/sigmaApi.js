import api from "./apiClient";

export const sigma = {
  importRule:     (data)            => api.post("/admin/sigma/rules/import", data),
  listRules:      (params)          => api.get("/admin/sigma/rules", { params }),
  getRule:        (id)              => api.get(`/admin/sigma/rules/${id}`),
  updateRule:     (id, data)        => api.patch(`/admin/sigma/rules/${id}`, data),
  enableRule:     (id)              => api.post(`/admin/sigma/rules/${id}/enable`),
  disableRule:    (id)              => api.post(`/admin/sigma/rules/${id}/disable`),
  runRule:        (id, data)        => api.post(`/admin/sigma/rules/${id}/run`, data),
  listExecutions: (params)          => api.get("/admin/sigma/executions", { params }),
  getExecution:   (id)              => api.get(`/admin/sigma/executions/${id}`),
  listResults:    (params)          => api.get("/admin/sigma/results", { params }),
};
