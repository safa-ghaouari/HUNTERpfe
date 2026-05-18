import api from "./apiClient";

export const auth = {
  login:          (email, password) => api.post("/auth/login", { email, password }),
  refresh:        (token)           => api.post("/auth/refresh", { token }),
  me:             ()                => api.get("/auth/me"),
  changePassword: (current_password, new_password) => api.put("/auth/me/password", { current_password, new_password }),
};
