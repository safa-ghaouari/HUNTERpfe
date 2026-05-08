import api from "./apiClient";

export const openvas = {
  import: (clientId) => api.post(`/admin/openvas/import/${clientId}`),
  findings: (clientId, params) => api.get(`/admin/openvas/findings/${clientId}`, { params }),
};
