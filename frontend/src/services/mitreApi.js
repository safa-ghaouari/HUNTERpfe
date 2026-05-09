import api from "./apiClient";

export const mitre = {
  // Techniques catalog
  listTechniques:   (params) => api.get("/admin/mitre/techniques", { params }),
  createTechnique:  (data)   => api.post("/admin/mitre/techniques", data),
  importTechniques: (data)   => api.post("/admin/mitre/techniques/import", data),
  getTechnique:     (id)     => api.get(`/admin/mitre/techniques/${id}`),

  // Alert MITRE mappings
  listAlertMappings:  (alertId)       => api.get(`/admin/alerts/${alertId}/mitre`),
  createAlertMapping: (alertId, data) => api.post(`/admin/alerts/${alertId}/mitre`, data),
  autoMapAlert:       (alertId)       => api.post(`/admin/alerts/${alertId}/mitre/auto-map`),

  // Correlation MITRE mappings
  listCorrelationMappings:  (corrId)       => api.get(`/admin/correlations/${corrId}/mitre`),
  createCorrelationMapping: (corrId, data) => api.post(`/admin/correlations/${corrId}/mitre`, data),
  autoMapCorrelation:       (corrId)       => api.post(`/admin/correlations/${corrId}/mitre/auto-map`),
};
