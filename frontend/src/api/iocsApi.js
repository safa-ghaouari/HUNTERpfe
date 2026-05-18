import api from "./apiClient";

export const iocs = {
  list: (params) => api.get("/admin/iocs", { params }),
  get: (id) => api.get(`/admin/iocs/${id}`),
  enrich: (id) => api.post(`/admin/iocs/${id}/enrich`),
  clientList: (params) => api.get("/client/iocs", { params }),
};
