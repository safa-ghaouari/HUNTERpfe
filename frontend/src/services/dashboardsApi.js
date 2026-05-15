import api from "./apiClient";

export const dashboards = {
  soc: () => api.get("/dashboard/soc"),
  client: () => api.get("/dashboard/client"),
  iocStats: () => api.get("/dashboard/ioc-stats"),
};
