import api from "./apiClient";

export const audit = {
  list: (params) => api.get("/admin/audit-logs", { params }),
};
