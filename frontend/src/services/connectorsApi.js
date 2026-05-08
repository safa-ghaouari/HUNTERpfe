import api from "./apiClient";

export const connectors = {
  // Templates
  listTemplates: () => api.get("/admin/connector-templates"),
  createTemplate: (data) => api.post("/admin/connector-templates", data),

  // Connector CRUD
  get: (id) => api.get(`/admin/connectors/${id}`),
  update: (id, data) => api.patch(`/admin/connectors/${id}`, data),

  // Endpoints
  listEndpoints: (id) => api.get(`/admin/connectors/${id}/endpoints`),
  createEndpoint: (id, data) => api.post(`/admin/connectors/${id}/endpoints`, data),
  updateEndpoint: (id, epId, data) => api.patch(`/admin/connectors/${id}/endpoints/${epId}`, data),
  deleteEndpoint: (id, epId) => api.delete(`/admin/connectors/${id}/endpoints/${epId}`),

  // Field mappings
  listMappings: (id) => api.get(`/admin/connectors/${id}/mappings`),
  createMapping: (id, data) => api.post(`/admin/connectors/${id}/mappings`, data),
  updateMapping: (id, mapId, data) => api.patch(`/admin/connectors/${id}/mappings/${mapId}`, data),
  deleteMapping: (id, mapId) => api.delete(`/admin/connectors/${id}/mappings/${mapId}`),

  // Auth profile
  getAuthProfile: (id) => api.get(`/admin/connectors/${id}/auth-profile`),
  createAuthProfile: (id, data) => api.post(`/admin/connectors/${id}/auth-profile`, data),
  updateAuthProfile: (id, data) => api.patch(`/admin/connectors/${id}/auth-profile`, data),

  // Runs & operations
  listRuns: (id, params) => api.get(`/admin/connectors/${id}/runs`, { params }),
  test: (id) => api.post(`/admin/connectors/${id}/test`),
  run: (id) => api.post(`/admin/connectors/${id}/run`),
  health: (id) => api.get(`/admin/connectors/${id}/health`),

  // Schedule
  updateSchedule: (id, data) => api.patch(`/admin/connectors/${id}/schedule`, data),
  enableSchedule: (id, data) => api.post(`/admin/connectors/${id}/schedule/enable`, data),
  disableSchedule: (id) => api.post(`/admin/connectors/${id}/schedule/disable`),
  listScheduled: () => api.get("/admin/connectors/scheduled"),
  listDue: () => api.get("/admin/connectors/due"),
};
