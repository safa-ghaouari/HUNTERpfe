import api from "./apiClient";

export const vpn = {
  // VPN connection management (scoped by client or by connection ID)
  listConnections: (clientId, params) => api.get(`/admin/clients/${clientId}/vpn-connections`, { params }),
  createConnection: (clientId, data) => api.post(`/admin/clients/${clientId}/vpn-connections`, data),
  getConnection: (id) => api.get(`/admin/vpn-connections/${id}`),
  updateConnection: (id, data) => api.patch(`/admin/vpn-connections/${id}`, data),
  revokeConnection: (id) => api.post(`/admin/vpn-connections/${id}/revoke`),
  runHealthCheck: (id) => api.post(`/admin/vpn-connections/${id}/health-check`),
  listHealthChecks: (id) => api.get(`/admin/vpn-connections/${id}/health`),

  // WireGuard peer lifecycle (scoped by client ID)
  provision: (clientId) => api.post(`/admin/vpn/${clientId}/provision`),
  revokePeer: (clientId) => api.delete(`/admin/vpn/${clientId}/peer`),
  downloadConfig: (clientId) => api.get(`/admin/vpn/${clientId}/config`, { responseType: "blob" }),
  getStatus: (clientId) => api.get(`/admin/vpn/${clientId}/status`),
};
