import React, { createContext, useContext, useEffect, useState } from "react";

import api, { AUTH_STORAGE_KEY, registerLogoutHandler } from "../services";

const AuthContext = createContext(null);

const EMPTY_AUTH_STATE = {
  token: null,
  user: null,
};

function getStoredAuthState() {
  if (typeof window === "undefined") {
    return EMPTY_AUTH_STATE;
  }

  try {
    const storedValue = window.localStorage.getItem(AUTH_STORAGE_KEY);
    if (!storedValue) {
      return EMPTY_AUTH_STATE;
    }

    const parsedValue = JSON.parse(storedValue);
    return {
      token: parsedValue.token ?? null,
      user: parsedValue.user ?? null,
    };
  } catch (error) {
    window.localStorage.removeItem(AUTH_STORAGE_KEY);
    return EMPTY_AUTH_STATE;
  }
}

function decodeJwtPayload(token) {
  if (!token || typeof window === "undefined") {
    return null;
  }
  try {
    const [, payload] = token.split(".");
    if (!payload) return null;
    const normalized = payload.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "=");
    return JSON.parse(window.atob(padded));
  } catch {
    return null;
  }
}

export function AuthProvider({ children }) {
  const [authState, setAuthState] = useState(getStoredAuthState);

  function persistAuthState(nextState) {
    setAuthState(nextState);
    window.localStorage.setItem(AUTH_STORAGE_KEY, JSON.stringify(nextState));
  }

  function clearAuthState() {
    setAuthState(EMPTY_AUTH_STATE);
    window.localStorage.removeItem(AUTH_STORAGE_KEY);
  }

  async function login(email, password) {
    const response = await api.post("/auth/login", {
      email,
      password,
    });

    const nextState = {
      token: response.data.access_token,
      user: response.data.user,
    };

    persistAuthState(nextState);
    return response.data.user;
  }

  async function refreshSession() {
    if (!authState.token) {
      return null;
    }

    const response = await api.post("/auth/refresh", { token: authState.token });
    const nextState = {
      token: response.data.access_token,
      user: response.data.user,
    };
    persistAuthState(nextState);
    return response.data.user;
  }

  function logout() {
    clearAuthState();
    window.location.assign("/login");
  }

  useEffect(() => {
    registerLogoutHandler(() => {
      clearAuthState();
      window.location.assign("/login");
    });

    return () => registerLogoutHandler(null);
  }, []);

  useEffect(() => {
    if (!authState.token) {
      return undefined;
    }

    const payload = decodeJwtPayload(authState.token);
    if (!payload?.exp) {
      return undefined;
    }

    const refreshMs = Math.max((payload.exp * 1000) - Date.now() - 5 * 60 * 1000, 0);
    const timer = window.setTimeout(() => {
      refreshSession().catch(() => logout());
    }, refreshMs);

    return () => window.clearTimeout(timer);
  }, [authState.token]);

  return (
    <AuthContext.Provider
      value={{
        token: authState.token,
        user: authState.user,
        isAuthenticated: Boolean(authState.token),
        role: authState.user?.role ?? "",
        login,
        refreshSession,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error("useAuth must be used within an AuthProvider.");
  }
  return context;
}
