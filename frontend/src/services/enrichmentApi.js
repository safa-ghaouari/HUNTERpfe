import api from "./apiClient";

export const enrichment = {
  run: (data) => api.post("/admin/enrichment/run", data),
  listResults: (params) => api.get("/admin/enrichment/results", { params }),
};
