import api from "./apiClient";

export const hypotheses = {
  list:            ()     => api.get("/admin/hypotheses"),
  get:             (id)   => api.get(`/admin/hypotheses/${id}`),
  create:          (data) => api.post("/admin/hypotheses", data),
  delete:          (id)   => api.delete(`/admin/hypotheses/${id}`),
  mitreTechniques: ()     => api.get("/admin/hypotheses/mitre-techniques"),
  observableTypes: ()     => api.get("/admin/hypotheses/observable-types"),
};
