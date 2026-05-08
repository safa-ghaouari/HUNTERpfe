import api from "./apiClient";

export const reports = {
  // Admin
  list: (params) => api.get("/admin/reports", { params }),
  get: (id) => api.get(`/admin/reports/${id}`),
  download: (id) => api.get(`/admin/reports/${id}/download`, { responseType: "blob" }),

  // Lifecycle
  review: (id, data) => api.patch(`/admin/reports/${id}/review`, data),
  publish: (id, data) => api.post(`/admin/reports/${id}/publish`, data),

  // Client
  clientList: (params) => api.get("/client/reports", { params }),
  clientGet: (id) => api.get(`/client/reports/${id}`),
  clientDownload: (id) => api.get(`/client/reports/${id}/download`, { responseType: "blob" }),
};
