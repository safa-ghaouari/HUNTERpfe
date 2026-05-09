import api from "./apiClient";

export const enrichment = {
  // Providers
  listProviders:  (params)     => api.get("/admin/enrichment/providers", { params }),
  createProvider: (data)       => api.post("/admin/enrichment/providers", data),
  updateProvider: (id, data)   => api.patch(`/admin/enrichment/providers/${id}`, data),

  // Global run + results
  run:         (data)          => api.post("/admin/enrichment/run", data),
  listResults: (params)        => api.get("/admin/enrichment/results", { params }),
  getResult:   (id)            => api.get(`/admin/enrichment/results/${id}`),

  // Alert enrichment
  listAlertEnrichment: (alertId)        => api.get(`/admin/alerts/${alertId}/enrichment`),
  runAlertEnrichment:  (alertId, data)  => api.post(`/admin/alerts/${alertId}/enrichment/run`, data),

  // Correlation enrichment
  listCorrelationEnrichment: (corrId)       => api.get(`/admin/correlations/${corrId}/enrichment`),
  runCorrelationEnrichment:  (corrId, data) => api.post(`/admin/correlations/${corrId}/enrichment/run`, data),
};
