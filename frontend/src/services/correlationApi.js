import api from "./apiClient";

// Legacy endpoints (kept for backward compat)
export const correlation = {
  run:        (clientId) => api.post(`/correlation/run/${clientId}`),
  findings:   (params)   => api.get("/correlation/findings", { params }),
  getFinding: (id)       => api.get(`/correlation/findings/${id}`),
};

// F8 — client-safe correlation routes
export const clientCorrelations = {
  list: (params) => api.get("/client/correlations", { params }),
  get:  (id)     => api.get(`/client/correlations/${id}`),
};

// F5/F6 — admin-scoped correlation routes
export const correlations = {
  list: (params) => api.get("/admin/correlations", { params }),
  get:  (id)     => api.get(`/admin/correlations/${id}`),

  // F6 — MITRE mappings
  getMitre:     (id)        => api.get(`/admin/correlations/${id}/mitre`),
  addMitre:     (id, data)  => api.post(`/admin/correlations/${id}/mitre`, data),
  autoMapMitre: (id)        => api.post(`/admin/correlations/${id}/mitre/auto-map`),

  // F6 — Enrichment
  getEnrichment: (id)       => api.get(`/admin/correlations/${id}/enrichment`),
  runEnrichment: (id, data) => api.post(`/admin/correlations/${id}/enrichment/run`, data),
};
