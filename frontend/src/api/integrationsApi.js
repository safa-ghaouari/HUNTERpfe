import api from "./apiClient";

export const integrations = {
  // Client self-service
  list:   ()                    => api.get("/client/integrations"),
  get:    (platform)            => api.get(`/client/integrations/${platform}`),
  save:   (platform, data)      => api.post(`/client/integrations/${platform}`, data),
  remove: (platform)            => api.delete(`/client/integrations/${platform}`),
  test:   (platform)            => api.post(`/client/integrations/${platform}/test`),

  // Admin view
  adminList:     (clientId) => api.get(`/admin/clients/${clientId}/integrations`),
  listForClient: (clientId) => api.get(`/admin/clients/${clientId}/integrations`),
};
