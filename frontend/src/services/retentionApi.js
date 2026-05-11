import api from "./apiClient";

export const retention = {
  getSettings:    ()       => api.get("/admin/retention/policy"),
  updateSettings: (data)   => api.patch("/admin/retention/policy", data),
  dryRun:         (data)   => api.post("/admin/retention/dry-run", data || {}),
  runNow:         ()       => api.post("/admin/retention/run", { dry_run: false, confirm: "APPLY_RETENTION" }),
};
