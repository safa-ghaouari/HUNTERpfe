import api from "./apiClient";

export const connectors = {
  // Templates
  listTemplates: () => api.get("/admin/connector-templates"),
  getTemplate: (id) => api.get(`/admin/connector-templates/${id}`),
  createTemplate: (data) => api.post("/admin/connector-templates", data),
  updateTemplate: (id, data) => api.put(`/admin/connector-templates/${id}`, data),
  deleteTemplate: (id) => api.delete(`/admin/connector-templates/${id}`),
  // Template endpoints
  listTemplateEndpoints: (id) => api.get(`/admin/connector-templates/${id}/endpoints`),
  createTemplateEndpoint: (id, data) => api.post(`/admin/connector-templates/${id}/endpoints`, data),
  updateTemplateEndpoint: (epId, data) => api.put(`/admin/connector-template-endpoints/${epId}`, data),
  deleteTemplateEndpoint: (epId) => api.delete(`/admin/connector-template-endpoints/${epId}`),
  // Template field mappings
  listTemplateMappings: (id) => api.get(`/admin/connector-templates/${id}/field-mappings`),
  createTemplateMapping: (id, data) => api.post(`/admin/connector-templates/${id}/field-mappings`, data),
  updateTemplateMapping: (mapId, data) => api.put(`/admin/field-mappings/${mapId}`, data),
  deleteTemplateMapping: (mapId) => api.delete(`/admin/field-mappings/${mapId}`),

  // Connector CRUD
  get: (id) => api.get(`/admin/connectors/${id}`),
  update: (id, data) => api.patch(`/admin/connectors/${id}`, data),
  delete: (id) => api.delete(`/admin/connectors/${id}`),
  checkReachability: (id) => api.post(`/admin/connectors/${id}/check-reachability`),

  // Endpoints
  listEndpoints: (id) => api.get(`/admin/connectors/${id}/endpoints`),
  createEndpoint: (id, data) => api.post(`/admin/connectors/${id}/endpoints`, data),
  updateEndpoint: (id, epId, data) => api.patch(`/admin/connectors/${id}/endpoints/${epId}`, data),
  deleteEndpoint: (id, epId) => api.delete(`/admin/connectors/${id}/endpoints/${epId}`),
  updateEndpointByType: (id, dataType, data) => api.patch(`/admin/connectors/${id}/endpoints/by-type/${dataType}`, data),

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
