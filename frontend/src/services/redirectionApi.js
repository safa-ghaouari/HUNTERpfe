import api from "./apiClient";

export const redirection = {
  list: (params) => api.get("/redirection/recommendations", { params }),
  approve: (id) => api.post(`/redirection/recommendations/${id}/approve`),
  reject: (id) => api.post(`/redirection/recommendations/${id}/reject`),
};
