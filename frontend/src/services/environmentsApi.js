import api from "./apiClient";

export const environments = {
  listForClient: (clientId) => api.get(`/admin/clients/${clientId}/environments`),
  create: (clientId, data) => api.post(`/admin/clients/${clientId}/environments`, data),
  get: (envId) => api.get(`/admin/environments/${envId}`),
  update: (envId, data) => api.patch(`/admin/environments/${envId}`, data),
  listConnectors: (envId) => api.get(`/admin/environments/${envId}/connectors`),
  createConnector: (envId, data) => api.post(`/admin/environments/${envId}/connectors`, data),
};
