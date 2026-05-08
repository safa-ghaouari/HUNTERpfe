import api from "./apiClient";

export const auditLogs = {
  list: (params) => api.get("/audit-logs", { params }),
};
