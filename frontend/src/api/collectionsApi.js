import api from "./apiClient";

export const collections = {
  list: () => api.get("/admin/collections"),
  get: (id) => api.get(`/admin/collections/${id}`),
  create: (data) => api.post("/admin/collections", data),
};
