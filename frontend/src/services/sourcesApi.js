import api from "./apiClient";

export const sources = {
  list: () => api.get("/admin/sources"),
  get: (id) => api.get(`/admin/sources/${id}`),
  create: (data) => api.post("/admin/sources", data),
  update: (id, data) => api.patch(`/admin/sources/${id}`, data),
  delete: (id) => api.delete(`/admin/sources/${id}`),
};
