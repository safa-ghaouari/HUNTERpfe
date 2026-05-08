import api from "./apiClient";

export const secureworks = {
  getConfig: (clientId) => api.get(`/admin/secureworks/config/${clientId}`),
  saveConfig: (clientId, data) => api.post(`/admin/secureworks/config/${clientId}`, data),
  test: (clientId) => api.post(`/admin/secureworks/test/${clientId}`),
  sync: (clientId) => api.post(`/admin/secureworks/sync/${clientId}`),
  health: (clientId) => api.get(`/admin/secureworks/health/${clientId}`),
  alerts: (clientId, params) => api.get(`/admin/secureworks/alerts/${clientId}`, { params }),
  investigations: (clientId, params) => api.get(`/admin/secureworks/investigations/${clientId}`, { params }),
};
