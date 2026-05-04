/**
 * Unit tests for services/api.js
 *
 * Verifies:
 *   - AUTH_STORAGE_KEY constant value
 *   - Every named service export exists with the expected method set
 *   - registerLogoutHandler is exported and callable
 *
 * No HTTP calls are made; we only test the module's public contract.
 */

import {
  AUTH_STORAGE_KEY,
  alerts,
  assets,
  auditLogs,
  auth,
  clients,
  collections,
  correlation,
  dashboards,
  hunting,
  iocs,
  notifications,
  openvas,
  platform,
  redirection,
  registerLogoutHandler,
  reports,
  secureworks,
  sourceHealth,
  sources,
} from "./api";

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

describe("AUTH_STORAGE_KEY", () => {
  test("has the expected value", () => {
    expect(AUTH_STORAGE_KEY).toBe("hunter_auth_state");
  });
});

// ---------------------------------------------------------------------------
// registerLogoutHandler
// ---------------------------------------------------------------------------

describe("registerLogoutHandler", () => {
  test("is a function", () => {
    expect(typeof registerLogoutHandler).toBe("function");
  });

  test("accepts a function handler without throwing", () => {
    expect(() => registerLogoutHandler(jest.fn())).not.toThrow();
  });

  test("accepts null to clear the handler without throwing", () => {
    expect(() => registerLogoutHandler(null)).not.toThrow();
  });
});

// ---------------------------------------------------------------------------
// Service shape helpers
// ---------------------------------------------------------------------------

function expectMethods(service, methods) {
  methods.forEach((method) => {
    expect(typeof service[method]).toBe(
      "function",
      `expected ${method} to be a function`
    );
  });
}

// ---------------------------------------------------------------------------
// auth
// ---------------------------------------------------------------------------

describe("auth service", () => {
  test("exports login", () => {
    expectMethods(auth, ["login"]);
  });
});

// ---------------------------------------------------------------------------
// clients
// ---------------------------------------------------------------------------

describe("clients service", () => {
  test("exports CRUD and user management methods", () => {
    expectMethods(clients, [
      "list", "get", "create", "update", "delete",
      "users", "createUser", "testConnection",
    ]);
  });
});

// ---------------------------------------------------------------------------
// sources
// ---------------------------------------------------------------------------

describe("sources service", () => {
  test("exports CRUD methods", () => {
    expectMethods(sources, ["list", "get", "create", "update", "delete"]);
  });
});

// ---------------------------------------------------------------------------
// collections
// ---------------------------------------------------------------------------

describe("collections service", () => {
  test("exports list, get, create", () => {
    expectMethods(collections, ["list", "get", "create"]);
  });
});

// ---------------------------------------------------------------------------
// hunting
// ---------------------------------------------------------------------------

describe("hunting service", () => {
  test("exports list, get, create, cancel", () => {
    expectMethods(hunting, ["list", "get", "create", "cancel"]);
  });
});

// ---------------------------------------------------------------------------
// alerts
// ---------------------------------------------------------------------------

describe("alerts service", () => {
  test("exports admin and client methods", () => {
    expectMethods(alerts, [
      "list", "get", "updateStatus",
      "clientList", "clientGet",
    ]);
  });
});

// ---------------------------------------------------------------------------
// iocs
// ---------------------------------------------------------------------------

describe("iocs service", () => {
  test("exports admin and client methods", () => {
    expectMethods(iocs, ["list", "get", "enrich", "clientList"]);
  });
});

// ---------------------------------------------------------------------------
// assets
// ---------------------------------------------------------------------------

describe("assets service", () => {
  test("exports clientList", () => {
    expectMethods(assets, ["clientList"]);
  });
});

// ---------------------------------------------------------------------------
// reports
// ---------------------------------------------------------------------------

describe("reports service", () => {
  test("exports admin and client methods", () => {
    expectMethods(reports, [
      "list", "get", "download",
      "clientList", "clientGet", "clientDownload",
    ]);
  });
});

// ---------------------------------------------------------------------------
// notifications
// ---------------------------------------------------------------------------

describe("notifications service", () => {
  test("exports list, unreadCount, markRead, markAllRead", () => {
    expectMethods(notifications, [
      "list", "unreadCount", "markRead", "markAllRead",
    ]);
  });
});

// ---------------------------------------------------------------------------
// platform
// ---------------------------------------------------------------------------

describe("platform service", () => {
  test("exports health, observability, status", () => {
    expectMethods(platform, ["health", "observability", "status"]);
  });
});

// ---------------------------------------------------------------------------
// secureworks
// ---------------------------------------------------------------------------

describe("secureworks service", () => {
  test("exports config, test, sync, health, alerts, investigations", () => {
    expectMethods(secureworks, [
      "getConfig", "saveConfig", "test", "sync",
      "health", "alerts", "investigations",
    ]);
  });
});

// ---------------------------------------------------------------------------
// openvas
// ---------------------------------------------------------------------------

describe("openvas service", () => {
  test("exports import and findings", () => {
    expectMethods(openvas, ["import", "findings"]);
  });
});

// ---------------------------------------------------------------------------
// correlation
// ---------------------------------------------------------------------------

describe("correlation service", () => {
  test("exports run, findings, getFinding", () => {
    expectMethods(correlation, ["run", "findings", "getFinding"]);
  });
});

// ---------------------------------------------------------------------------
// dashboards
// ---------------------------------------------------------------------------

describe("dashboards service", () => {
  test("exports soc and client", () => {
    expectMethods(dashboards, ["soc", "client"]);
  });
});

// ---------------------------------------------------------------------------
// sourceHealth
// ---------------------------------------------------------------------------

describe("sourceHealth service", () => {
  test("exports list", () => {
    expectMethods(sourceHealth, ["list"]);
  });
});

// ---------------------------------------------------------------------------
// auditLogs
// ---------------------------------------------------------------------------

describe("auditLogs service", () => {
  test("exports list", () => {
    expectMethods(auditLogs, ["list"]);
  });
});

// ---------------------------------------------------------------------------
// redirection
// ---------------------------------------------------------------------------

describe("redirection service", () => {
  test("exports list, approve, reject", () => {
    expectMethods(redirection, ["list", "approve", "reject"]);
  });
});
