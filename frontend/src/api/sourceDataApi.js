import api from "./apiClient";

export const sourceData = {
  list: (params) => api.get("/admin/sources/data", { params }),
  delete: (id) => api.delete(`/admin/sources/data/${id}`),
  clearBySource: (sourceId) => api.delete(`/admin/sources/${sourceId}/data`),
};
