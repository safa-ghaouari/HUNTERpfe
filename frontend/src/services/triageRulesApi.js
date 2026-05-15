import api from "./apiClient";

export const triageRules = {
  list:          ()         => api.get("/admin/triage-rules"),
  get:           (id)       => api.get(`/admin/triage-rules/${id}`),
  create:        (data)     => api.post("/admin/triage-rules", data),
  update:        (id, data) => api.patch(`/admin/triage-rules/${id}`, data),
  delete:        (id)       => api.delete(`/admin/triage-rules/${id}`),
  evaluatePending: ()       => api.post("/admin/triage-rules/evaluate-pending"),
  evaluateAlert: (alertId)  => api.post(`/admin/triage-rules/evaluate-alert/${alertId}`),
};
