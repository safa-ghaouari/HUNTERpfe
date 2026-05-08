import api from "./apiClient";

export const vpn = {
  listConnections: (params) => api.get("/admin/vpn/connections", { params }),
  createConnection: (data) => api.post("/admin/vpn/connections", data),
  getConnection: (id) => api.get(`/admin/vpn/connections/${id}`),
  updateConnection: (id, data) => api.patch(`/admin/vpn/connections/${id}`, data),
  deleteConnection: (id) => api.delete(`/admin/vpn/connections/${id}`),
  listPeers: (id) => api.get(`/admin/vpn/connections/${id}/peers`),
  createPeer: (id, data) => api.post(`/admin/vpn/connections/${id}/peers`, data),
  deletePeer: (id, peerId) => api.delete(`/admin/vpn/connections/${id}/peers/${peerId}`),
  downloadConfig: (id) => api.get(`/admin/vpn/connections/${id}/config`, { responseType: "blob" }),
};
