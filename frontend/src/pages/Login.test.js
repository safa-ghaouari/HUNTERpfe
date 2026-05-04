/**
 * Unit tests for pages/Login.js
 *
 * Verifies:
 *   - Login page renders the expected structure (brand, heading, inputs)
 *   - Password show/hide toggle changes input type
 *   - Preview-credential buttons fill in email and password fields
 *   - Form submission calls login() with the entered credentials
 *   - API errors are displayed in the UI
 *   - An already-authenticated user is redirected on mount
 */

import React from "react";
import { createRoot } from "react-dom/client";
import { act } from "react-dom/test-utils";

// ---------------------------------------------------------------------------
// Mocks — declared before imports so jest.mock() hoisting sees them
// ---------------------------------------------------------------------------

const mockNavigate = jest.fn();
const mockLogin    = jest.fn();

jest.mock("react-router-dom", () => ({
  ...jest.requireActual("react-router-dom"),
  useNavigate: () => mockNavigate,
}));

jest.mock("../contexts/AuthContext", () => ({
  useAuth: jest.fn(),
}));

import Login from "./Login";
import { useAuth } from "../contexts/AuthContext";

globalThis.IS_REACT_ACT_ENVIRONMENT = true;

// ---------------------------------------------------------------------------
// Setup / teardown
// ---------------------------------------------------------------------------

/** Default: unauthenticated user */
function setAuthState(overrides = {}) {
  useAuth.mockReturnValue({
    isAuthenticated: false,
    role: "",
    login: mockLogin,
    ...overrides,
  });
}

let container;
let root;

beforeEach(() => {
  jest.clearAllMocks();
  setAuthState();

  container = document.createElement("div");
  document.body.appendChild(container);
  root = createRoot(container);
});

afterEach(() => {
  act(() => { root.unmount(); });
  container.remove();
});

// ---------------------------------------------------------------------------
// Rendering helpers
// ---------------------------------------------------------------------------

function renderLogin() {
  act(() => { root.render(<Login />); });
}

function getEmailInput()    { return container.querySelector('input[type="email"]'); }
function getPasswordInput() { return container.querySelector('input[type="password"], input[id="login-password"]'); }
function getSubmitButton()  { return container.querySelector('button[type="submit"]'); }
function getShowHideButton(){ return container.querySelector(".login-show-btn"); }

/** Simulate a React-controlled input change. */
function fillInput(input, value) {
  const nativeSetter = Object.getOwnPropertyDescriptor(
    window.HTMLInputElement.prototype, "value"
  ).set;
  nativeSetter.call(input, value);
  input.dispatchEvent(new Event("input",  { bubbles: true }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
}

// ---------------------------------------------------------------------------
// Structure
// ---------------------------------------------------------------------------

describe("Login page — structure", () => {
  test("renders the HUNTER brand", () => {
    renderLogin();
    expect(container.textContent).toContain("HUNTER");
  });

  test("renders the 'Secure Access' eyebrow", () => {
    renderLogin();
    expect(container.textContent).toContain("Secure Access");
  });

  test("renders the Sign in heading", () => {
    renderLogin();
    expect(container.textContent).toContain("Sign in");
  });

  test("renders an email input", () => {
    renderLogin();
    expect(getEmailInput()).not.toBeNull();
  });

  test("renders a password input", () => {
    renderLogin();
    const pw = container.querySelector("#login-password");
    expect(pw).not.toBeNull();
  });

  test("renders a submit button", () => {
    renderLogin();
    expect(getSubmitButton()).not.toBeNull();
  });

  test("submit button label is 'Sign in'", () => {
    renderLogin();
    expect(getSubmitButton().textContent).toContain("Sign in");
  });

  test("renders preview credentials section", () => {
    renderLogin();
    expect(container.querySelector(".login-preview")).not.toBeNull();
  });
});

// ---------------------------------------------------------------------------
// Show / Hide password toggle
// ---------------------------------------------------------------------------

describe("show/hide password toggle", () => {
  test("password input starts as type='password'", () => {
    renderLogin();
    const pwInput = container.querySelector("#login-password");
    expect(pwInput.type).toBe("password");
  });

  test("clicking SHOW changes type to 'text'", () => {
    renderLogin();
    const showBtn = getShowHideButton();
    expect(showBtn).not.toBeNull();

    act(() => { showBtn.click(); });

    const pwInput = container.querySelector("#login-password");
    expect(pwInput.type).toBe("text");
  });

  test("clicking SHOW then HIDE restores type to 'password'", () => {
    renderLogin();
    const showBtn = getShowHideButton();

    act(() => { showBtn.click(); }); // → text
    act(() => { showBtn.click(); }); // → password

    const pwInput = container.querySelector("#login-password");
    expect(pwInput.type).toBe("password");
  });

  test("button label toggles between SHOW and HIDE", () => {
    renderLogin();
    const showBtn = getShowHideButton();
    expect(showBtn.textContent).toBe("SHOW");

    act(() => { showBtn.click(); });
    expect(showBtn.textContent).toBe("HIDE");

    act(() => { showBtn.click(); });
    expect(showBtn.textContent).toBe("SHOW");
  });
});

// ---------------------------------------------------------------------------
// Preview credentials
// ---------------------------------------------------------------------------

describe("preview credential buttons", () => {
  test("two preview buttons are rendered", () => {
    renderLogin();
    const btns = container.querySelectorAll(".login-preview__btn");
    expect(btns.length).toBe(2);
  });

  test("first button fills in the SOC Admin email", () => {
    renderLogin();
    const firstBtn = container.querySelectorAll(".login-preview__btn")[0];
    act(() => { firstBtn.click(); });
    expect(getEmailInput().value).toBe("soc.admin@hunter.local");
  });

  test("second button fills in the Client email", () => {
    renderLogin();
    const secondBtn = container.querySelectorAll(".login-preview__btn")[1];
    act(() => { secondBtn.click(); });
    expect(getEmailInput().value).toBe("client.preview@hunter.local");
  });
});

// ---------------------------------------------------------------------------
// Form submission
// ---------------------------------------------------------------------------

describe("form submission", () => {
  test("calls login() with entered email and password", async () => {
    mockLogin.mockResolvedValue({ role: "admin_soc" });
    renderLogin();

    act(() => { fillInput(getEmailInput(), "admin@hunter.test"); });
    act(() => { fillInput(container.querySelector("#login-password"), "S3cret!"); });

    await act(async () => {
      const form = container.querySelector("form");
      form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    });

    expect(mockLogin).toHaveBeenCalledWith("admin@hunter.test", "S3cret!");
  });

  test("navigates to /admin/dashboard after admin login", async () => {
    mockLogin.mockResolvedValue({ role: "admin_soc" });
    renderLogin();

    act(() => { fillInput(getEmailInput(), "admin@hunter.test"); });
    act(() => { fillInput(container.querySelector("#login-password"), "S3cret!"); });

    await act(async () => {
      container.querySelector("form").dispatchEvent(
        new Event("submit", { bubbles: true, cancelable: true })
      );
    });

    expect(mockNavigate).toHaveBeenCalledWith("/admin/dashboard", { replace: true });
  });

  test("navigates to /client/dashboard after client login", async () => {
    mockLogin.mockResolvedValue({ role: "client" });
    renderLogin();

    act(() => { fillInput(getEmailInput(), "client@hunter.test"); });
    act(() => { fillInput(container.querySelector("#login-password"), "Pass1!"); });

    await act(async () => {
      container.querySelector("form").dispatchEvent(
        new Event("submit", { bubbles: true, cancelable: true })
      );
    });

    expect(mockNavigate).toHaveBeenCalledWith("/client/dashboard", { replace: true });
  });

  test("shows an error message on failed login", async () => {
    const error = Object.assign(new Error("Bad request"), {
      response: { data: { detail: "Invalid credentials." } },
    });
    mockLogin.mockRejectedValue(error);
    renderLogin();

    act(() => { fillInput(getEmailInput(), "bad@hunter.test"); });
    act(() => { fillInput(container.querySelector("#login-password"), "wrong"); });

    await act(async () => {
      container.querySelector("form").dispatchEvent(
        new Event("submit", { bubbles: true, cancelable: true })
      );
    });

    expect(container.querySelector(".login-error")).not.toBeNull();
    expect(container.textContent).toContain("Invalid credentials.");
  });

  test("shows a generic error when API response has no detail", async () => {
    mockLogin.mockRejectedValue(new Error("Network Error"));
    renderLogin();

    await act(async () => {
      container.querySelector("form").dispatchEvent(
        new Event("submit", { bubbles: true, cancelable: true })
      );
    });

    expect(container.querySelector(".login-error")).not.toBeNull();
    expect(container.textContent).toContain("Authentication failed");
  });

  test("disables the submit button while submitting", async () => {
    let resolveLogin;
    mockLogin.mockReturnValue(new Promise((res) => { resolveLogin = res; }));
    renderLogin();

    act(() => {
      container.querySelector("form").dispatchEvent(
        new Event("submit", { bubbles: true, cancelable: true })
      );
    });

    // Button should be disabled while the promise is pending.
    expect(getSubmitButton().disabled).toBe(true);

    // Clean up the pending promise.
    await act(async () => { resolveLogin({ role: "admin_soc" }); });
  });
});

// ---------------------------------------------------------------------------
// Already authenticated
// ---------------------------------------------------------------------------

describe("already authenticated user", () => {
  test("admin_soc is redirected to /admin/dashboard", () => {
    setAuthState({ isAuthenticated: true, role: "admin_soc" });
    renderLogin();
    expect(mockNavigate).toHaveBeenCalledWith("/admin/dashboard", { replace: true });
  });

  test("client is redirected to /client/dashboard", () => {
    setAuthState({ isAuthenticated: true, role: "client" });
    renderLogin();
    expect(mockNavigate).toHaveBeenCalledWith("/client/dashboard", { replace: true });
  });
});
