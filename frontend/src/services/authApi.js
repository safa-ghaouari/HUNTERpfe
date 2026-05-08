import api from "./apiClient";

export const auth = {
  login: (email, password) => api.post("/auth/login", { email, password }),
};
