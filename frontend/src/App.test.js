import React from "react";
import { createRoot } from "react-dom/client";
import { act } from "react-dom/test-utils";

jest.mock("./api", () => ({
  __esModule: true,
  AUTH_STORAGE_KEY: "hunter_auth_state",
  registerLogoutHandler: jest.fn(),
  default: {
    post: jest.fn(),
    interceptors: {
      request: { use: jest.fn() },
      response: { use: jest.fn() },
    },
  },
}));

jest.mock("./pages/admin/sources/SourcesDataPage", () => {
  const React = require("react");
  const { useToast } = require("./components/PortalShell");

  return function MockSourcesDataPage() {
    const toast = useToast();
    return React.createElement(
      "button",
      {
        "data-testid": "create-source",
        onClick: () => toast("Source created", "success"),
      },
      "Create Source"
    );
  };
});

globalThis.IS_REACT_ACT_ENVIRONMENT = true;

import App from "./App";

describe("App", () => {
  let container;
  let root;

  beforeEach(() => {
    window.localStorage.clear();
    window.history.pushState({}, "", "/login");
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
  });

  afterEach(() => {
    act(() => {
      root.unmount();
    });
    container.remove();
  });

  it("renders the login screen for unauthenticated users", () => {
    act(() => {
      root.render(<App />);
    });

    expect(container.textContent).toContain("Secure Access");
    expect(container.textContent).toContain("Sign in");
    expect(container.textContent).toContain("HUNTER");
  });

  it("provides toast context to routed pages", () => {
    window.localStorage.setItem("hunter_auth_state", JSON.stringify({
      token: "test-token",
      user: { role: "admin_soc" },
    }));
    window.history.pushState({}, "", "/admin/sources-data");

    act(() => {
      root.render(<App />);
    });

    act(() => {
      container
        .querySelector('[data-testid="create-source"]')
        .dispatchEvent(new MouseEvent("click", { bubbles: true }));
    });

    expect(container.querySelector(".toast--success").textContent).toBe("Source created");
  });
});
