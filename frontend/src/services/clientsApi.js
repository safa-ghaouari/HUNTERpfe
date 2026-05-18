import api from "./apiClient";

export const clients = {
  list: () => api.get("/admin/clients"),
  get: (id) => api.get(`/admin/clients/${id}`),
  create: (data) => api.post("/admin/clients", data),
  onboard: (data) => api.post("/admin/clients/onboard", data),
  provision: (payload) => api.post("/admin/clients/provision", payload),
  update: (id, data) => api.patch(`/admin/clients/${id}`, data),
  delete: (id) => api.delete(`/admin/clients/${id}`),
  users: (id) => api.get(`/admin/clients/${id}/users`),
  createUser: (id, data) => api.post(`/admin/clients/${id}/users`, data),
  testConnection: (id) => api.post(`/admin/clients/${id}/test-connection`),
  getAgentConfig: (id) => api.get(`/admin/clients/${id}/agent-config`),
  triggerCollection: (id, data) => api.post(`/admin/clients/${id}/logs/collect`, data || {}),
  ingestLogs: (id, data) => api.post(`/admin/clients/${id}/ingest/logs`, data),
  ingestAssets: (id, data) => api.post(`/admin/clients/${id}/ingest/assets`, data),
  ingestVulnerabilities: (id, data) => api.post(`/admin/clients/${id}/ingest/vulnerabilities`, data),
};
