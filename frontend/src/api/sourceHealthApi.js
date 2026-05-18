import api from "./apiClient";

export const sourceHealth = {
  list: () => api.get("/source-health"),
};
