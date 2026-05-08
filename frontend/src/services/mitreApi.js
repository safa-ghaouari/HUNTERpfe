import api from "./apiClient";

export const mitre = {
  listTechniques: (params) => api.get("/admin/mitre/techniques", { params }),
  importTechniques: (data) => api.post("/admin/mitre/techniques/import", data),
  getTechnique: (techniqueId) => api.get(`/admin/mitre/techniques/${techniqueId}`),
};
