import api from "./apiClient";

export const alerts = {
  // Admin list / detail
  list: (params) => api.get("/admin/alerts", { params }),
  get: (id) => api.get(`/admin/alerts/${id}`),
  updateStatus: (id, alertStatus) => api.patch(`/admin/alerts/${id}`, { status: alertStatus }),

  // Triage workflow
  triage: (id, data) => api.patch(`/admin/alerts/${id}/triage`, data),
  addNote: (id, note) => api.post(`/admin/alerts/${id}/notes`, { note }),
  escalate: (id, data) => api.post(`/admin/alerts/${id}/escalate`, data),
  close: (id, data) => api.post(`/admin/alerts/${id}/close`, data),

  // Feedback
  listFeedback: (id) => api.get(`/admin/alerts/${id}/feedback`),
  submitFeedback: (id, data) => api.post(`/admin/alerts/${id}/feedback`, data),

  // Verdict suggestion
  getSuggestion: (id) => api.get(`/admin/alerts/${id}/suggestion`),

  // MITRE ATT&CK
  getMitre: (id) => api.get(`/admin/alerts/${id}/mitre`),
  addMitre: (id, data) => api.post(`/admin/alerts/${id}/mitre`, data),
  autoMapMitre: (id) => api.post(`/admin/alerts/${id}/mitre/auto-map`),

  // Enrichment
  getEnrichment: (id) => api.get(`/admin/alerts/${id}/enrichment`),
  runEnrichment: (id) => api.post(`/admin/alerts/${id}/enrichment/run`),

  // Client routes
  clientList: (params) => api.get("/client/alerts", { params }),
  clientGet: (id) => api.get(`/client/alerts/${id}`),
};
