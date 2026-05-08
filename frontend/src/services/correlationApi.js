import api from "./apiClient";

// Legacy endpoints (kept for backward compat)
export const correlation = {
  run:        (clientId) => api.post(`/correlation/run/${clientId}`),
  findings:   (params)   => api.get("/correlation/findings", { params }),
  getFinding: (id)       => api.get(`/correlation/findings/${id}`),
};

// F5 — admin-scoped correlation routes
export const correlations = {
  list: (params) => api.get("/admin/correlations", { params }),
  get:  (id)     => api.get(`/admin/correlations/${id}`),
};
