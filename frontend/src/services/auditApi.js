import api from "./apiClient";

export const auditLogs = {
  list: (params) => api.get("/admin/audit-logs", { params }),
};
