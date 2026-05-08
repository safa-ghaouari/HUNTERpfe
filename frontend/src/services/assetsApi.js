import api from "./apiClient";

export const assets = {
  list: (params) => api.get("/admin/assets", { params }),
  get: (id) => api.get(`/admin/assets/${id}`),
  clientList: (params) => api.get("/client/assets", { params }),
};
