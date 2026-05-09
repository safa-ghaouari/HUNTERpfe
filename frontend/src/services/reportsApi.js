import api from "./apiClient";

export const reports = {
  // Admin CRUD
  list:     (params) => api.get("/admin/reports", { params }),
  get:      (id)     => api.get(`/admin/reports/${id}`),

  // Lifecycle
  generate: (id)       => api.post(`/admin/reports/${id}/generate`),
  review:   (id, data) => api.patch(`/admin/reports/${id}/review`, data),
  publish:  (id, data) => api.post(`/admin/reports/${id}/publish`, data),
  archive:  (id)       => api.post(`/admin/reports/${id}/archive`),

  // Download (returns blob)
  download: (id) => api.get(`/admin/reports/${id}/download`, { responseType: "blob" }),

  // Client-safe routes
  clientList:     (params) => api.get("/client/reports", { params }),
  clientGet:      (id)     => api.get(`/client/reports/${id}`),
  clientDownload: (id)     => api.get(`/client/reports/${id}/download`, { responseType: "blob" }),
};
