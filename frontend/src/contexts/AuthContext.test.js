/**
 * Unit tests for contexts/AuthContext.js
 *
 * Verifies:
 *   - Initial state (no localStorage) is unauthenticated
 *   - State is restored from valid localStorage on mount
 *   - Invalid / missing localStorage is handled gracefully
 *   - login() calls the API, persists state, and returns the user
 *   - logout() clears localStorage and redirects to /login
 *   - useAuth() throws a meaningful error outside an AuthProvider
 */

import React, { useEffect } from "react";
import { createRoot } from "react-dom/client";
import { act } from "react-dom/test-utils";

// Must be declared before jest.mock so the mock factory can close over it.
let mockApiPost;

jest.mock("../services/api", () => ({
  __esModule: true,
  AUTH_STORAGE_KEY: "hunter_auth_state",
  registerLogoutHandler: jest.fn(),
  default: {
    get post() { return mockApiPost; },
    interceptors: {
      request: { use: jest.fn() },
      response: { use: jest.fn() },
    },
  },
}));

import { AuthProvider, useAuth } from "./AuthContext";
import { AUTH_STORAGE_KEY } from "../services/api";

globalThis.IS_REACT_ACT_ENVIRONMENT = true;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Renders AuthProvider and exposes the auth context via a captured ref.
 * Returns { container, getCtx } where getCtx() returns the latest context.
 */
function renderAuthProvider(initialLocalStorage = null) {
  if (initialLocalStorage !== null) {
    window.localStorage.setItem(AUTH_STORAGE_KEY, JSON.stringify(initialLocalStorage));
  }

  let capturedCtx = null;

  function Consumer() {
    const ctx = useAuth();
    useEffect(() => { capturedCtx = ctx; });
    return null;
  }

  const container = document.createElement("div");
  document.body.appendChild(container);
  const root = createRoot(container);

  act(() => {
    root.render(
      <AuthProvider>
        <Consumer />
      </AuthProvider>
    );
  });

  return {
    container,
    getCtx: () => capturedCtx,
    unmount: () => act(() => root.unmount()),
  };
}

// ---------------------------------------------------------------------------
// Setup / teardown
// ---------------------------------------------------------------------------

beforeEach(() => {
  window.localStorage.clear();
  mockApiPost = jest.fn();

  // Spy on window.location.assign so logout can be observed without navigation.
  Object.defineProperty(window, "location", {
    value: { assign: jest.fn(), href: "http://localhost/" },
    writable: true,
  });
});

afterEach(() => {
  document.body.innerHTML = "";
});

// ---------------------------------------------------------------------------
// Initial state — no localStorage
// ---------------------------------------------------------------------------

describe("initial state (no stored session)", () => {
  test("isAuthenticated is false", () => {
    const { getCtx, unmount } = renderAuthProvider();
    expect(getCtx().isAuthenticated).toBe(false);
    unmount();
  });

  test("token is null", () => {
    const { getCtx, unmount } = renderAuthProvider();
    expect(getCtx().token).toBeNull();
    unmount();
  });

  test("user is null", () => {
    const { getCtx, unmount } = renderAuthProvider();
    expect(getCtx().user).toBeNull();
    unmount();
  });

  test("role is empty string", () => {
    const { getCtx, unmount } = renderAuthProvider();
    expect(getCtx().role).toBe("");
    unmount();
  });
});

// ---------------------------------------------------------------------------
// State restored from localStorage
// ---------------------------------------------------------------------------

describe("state restored from localStorage", () => {
  const stored = {
    token: "stored-jwt-token",
    user: { email: "admin@hunter.test", role: "admin_soc" },
  };

  test("isAuthenticated is true", () => {
    const { getCtx, unmount } = renderAuthProvider(stored);
    expect(getCtx().isAuthenticated).toBe(true);
    unmount();
  });

  test("token matches stored value", () => {
    const { getCtx, unmount } = renderAuthProvider(stored);
    expect(getCtx().token).toBe("stored-jwt-token");
    unmount();
  });

  test("role matches stored user role", () => {
    const { getCtx, unmount } = renderAuthProvider(stored);
    expect(getCtx().role).toBe("admin_soc");
    unmount();
  });
});

// ---------------------------------------------------------------------------
// Graceful handling of bad localStorage
// ---------------------------------------------------------------------------

describe("invalid localStorage content", () => {
  test("corrupted JSON falls back to unauthenticated state", () => {
    window.localStorage.setItem(AUTH_STORAGE_KEY, "}{not valid json");
    const { getCtx, unmount } = renderAuthProvider(null);
    expect(getCtx().isAuthenticated).toBe(false);
    expect(getCtx().token).toBeNull();
    unmount();
  });

  test("corrupted entry is removed from localStorage", () => {
    window.localStorage.setItem(AUTH_STORAGE_KEY, "}{not valid json");
    const { unmount } = renderAuthProvider(null);
    expect(window.localStorage.getItem(AUTH_STORAGE_KEY)).toBeNull();
    unmount();
  });
});

// ---------------------------------------------------------------------------
// login()
// ---------------------------------------------------------------------------

describe("login()", () => {
  const apiResponse = {
    data: {
      access_token: "new-jwt-token",
      user: { email: "admin@hunter.test", role: "admin_soc" },
    },
  };

  test("calls API with correct email and password", async () => {
    mockApiPost = jest.fn().mockResolvedValue(apiResponse);
    const { getCtx, unmount } = renderAuthProvider();

    await act(async () => {
      await getCtx().login("admin@hunter.test", "Pass1234!");
    });

    expect(mockApiPost).toHaveBeenCalledWith("/auth/login", {
      email: "admin@hunter.test",
      password: "Pass1234!",
    });
    unmount();
  });

  test("sets isAuthenticated to true after success", async () => {
    mockApiPost = jest.fn().mockResolvedValue(apiResponse);
    const { getCtx, unmount } = renderAuthProvider();

    await act(async () => {
      await getCtx().login("admin@hunter.test", "Pass1234!");
    });

    expect(getCtx().isAuthenticated).toBe(true);
    unmount();
  });

  test("persists token and user to localStorage", async () => {
    mockApiPost = jest.fn().mockResolvedValue(apiResponse);
    const { getCtx, unmount } = renderAuthProvider();

    await act(async () => {
      await getCtx().login("admin@hunter.test", "Pass1234!");
    });

    const stored = JSON.parse(window.localStorage.getItem(AUTH_STORAGE_KEY));
    expect(stored.token).toBe("new-jwt-token");
    expect(stored.user.role).toBe("admin_soc");
    unmount();
  });

  test("returns the user object on success", async () => {
    mockApiPost = jest.fn().mockResolvedValue(apiResponse);
    const { getCtx, unmount } = renderAuthProvider();

    let result;
    await act(async () => {
      result = await getCtx().login("admin@hunter.test", "Pass1234!");
    });

    expect(result).toEqual(apiResponse.data.user);
    unmount();
  });

  test("propagates API errors to the caller", async () => {
    const error = Object.assign(new Error("Unauthorized"), {
      response: { status: 401, data: { detail: "Invalid credentials" } },
    });
    mockApiPost = jest.fn().mockRejectedValue(error);
    const { getCtx, unmount } = renderAuthProvider();

    await act(async () => {
      await expect(getCtx().login("bad@hunter.test", "wrong")).rejects.toThrow("Unauthorized");
    });

    expect(getCtx().isAuthenticated).toBe(false);
    unmount();
  });
});

// ---------------------------------------------------------------------------
// logout()
// ---------------------------------------------------------------------------

describe("logout()", () => {
  test("clears token and user from state", () => {
    const stored = {
      token: "active-token",
      user: { email: "admin@hunter.test", role: "admin_soc" },
    };
    const { getCtx, unmount } = renderAuthProvider(stored);

    act(() => { getCtx().logout(); });

    expect(getCtx().isAuthenticated).toBe(false);
    expect(getCtx().token).toBeNull();
    unmount();
  });

  test("removes auth state from localStorage", () => {
    const stored = {
      token: "active-token",
      user: { email: "admin@hunter.test", role: "admin_soc" },
    };
    const { getCtx, unmount } = renderAuthProvider(stored);

    act(() => { getCtx().logout(); });

    expect(window.localStorage.getItem(AUTH_STORAGE_KEY)).toBeNull();
    unmount();
  });

  test("navigates to /login", () => {
    const { getCtx, unmount } = renderAuthProvider();
    act(() => { getCtx().logout(); });
    expect(window.location.assign).toHaveBeenCalledWith("/login");
    unmount();
  });
});

// ---------------------------------------------------------------------------
// useAuth() outside AuthProvider
// ---------------------------------------------------------------------------

describe("useAuth() without AuthProvider", () => {
  test("throws a descriptive error", () => {
    // Suppress the expected error boundary output in the test console.
    const consoleSpy = jest.spyOn(console, "error").mockImplementation(() => {});

    function Bare() {
      useAuth();
      return null;
    }

    const container = document.createElement("div");
    document.body.appendChild(container);
    const root = createRoot(container);

    expect(() => {
      act(() => { root.render(<Bare />); });
    }).toThrow();

    consoleSpy.mockRestore();
    act(() => root.unmount());
  });
});
