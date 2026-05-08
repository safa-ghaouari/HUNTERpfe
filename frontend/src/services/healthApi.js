import api from "./apiClient";

export const health = {
  basic: () => api.get("/health"),
  deep: () => api.get("/health/deep"),
};
