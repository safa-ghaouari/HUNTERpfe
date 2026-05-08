import api from "./apiClient";

// Legacy export — preserved for existing code using /admin/hunting routes
export const hunting = {
  list:   (params) => api.get("/admin/hunting", { params }),
  get:    (id)     => api.get(`/admin/hunting/${id}`),
  create: (data)   => api.post("/admin/hunting", data),
  cancel: (id)     => api.patch(`/admin/hunting/${id}`),
};

// F4 export — uses /admin/hunts routes with full Phase-22B surface
export const hunts = {
  list:             (params) => api.get("/admin/hunts", { params }),
  get:              (id)     => api.get(`/admin/hunts/${id}`),
  create:           (data)   => api.post("/admin/hunts", data),
  run:              (id)     => api.post(`/admin/hunts/${id}/run`),
  cancel:           (id)     => api.patch(`/admin/hunting/${id}`),
  getExecutionPlan: (id)     => api.get(`/admin/hunts/${id}/execution-plan`),
  runPreflight:     (id)     => api.post(`/admin/hunts/${id}/preflight`),
};
