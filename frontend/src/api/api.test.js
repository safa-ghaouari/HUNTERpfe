/**
 * Unit tests for services/index.js (central API aggregator)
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
  audit,
  auth,
  clientCorrelations,
  clients,
  collections,
  connectors,
  correlation,
  correlations,
  dashboards,
  enrichment,
  environments,
  health,
  hunts,
  hunting,
  iocs,
  notifications,
  platform,
  registerLogoutHandler,
  reports,
  sigma,
  sourceHealth,
  sources,
} from "./index";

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
  test("exports login and account methods", () => {
    expectMethods(auth, ["login", "refresh", "me", "changePassword"]);
  });
});

// ---------------------------------------------------------------------------
// clients
// ---------------------------------------------------------------------------

describe("clients service", () => {
  test("exports CRUD and user management methods", () => {
    expectMethods(clients, [
      "list", "get", "create", "update", "delete",
      "users", "createUser", "testConnection", "getAgentConfig",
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

describe("hunts service", () => {
  test("exports current hunt workflow methods", () => {
    expectMethods(hunts, [
      "list", "get", "create", "run", "cancel",
      "getExecutionPlan", "runPreflight",
    ]);
  });
});

// ---------------------------------------------------------------------------
// alerts
// ---------------------------------------------------------------------------

describe("alerts service", () => {
  test("exports admin and client methods", () => {
    expectMethods(alerts, [
      "list", "get", "updateStatus", "triage", "addNote", "escalate", "close",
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
  test("exports admin and client methods", () => {
    expectMethods(assets, ["list", "get", "clientList"]);
  });
});

// ---------------------------------------------------------------------------
// reports
// ---------------------------------------------------------------------------

describe("reports service", () => {
  test("exports admin and client methods", () => {
    expectMethods(reports, [
      "list", "get", "generate", "review", "publish", "archive", "download",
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
  test("exports health, status", () => {
    expectMethods(platform, ["health", "status"]);
  });
});

// ---------------------------------------------------------------------------
// environments
// ---------------------------------------------------------------------------

describe("environments service", () => {
  test("exports environment and connector helpers", () => {
    expectMethods(environments, [
      "listForClient", "create", "get", "update", "delete",
      "checkAccess", "listConnectors", "createConnector",
    ]);
  });
});

// ---------------------------------------------------------------------------
// connectors
// ---------------------------------------------------------------------------

describe("connectors service", () => {
  test("exports template, connector, auth, run, and schedule methods", () => {
    expectMethods(connectors, [
      "listTemplates", "getTemplate", "createTemplate", "updateTemplate", "deleteTemplate",
      "get", "update", "delete", "checkReachability",
      "getAuthProfile", "createAuthProfile", "updateAuthProfile",
      "listRuns", "test", "run", "health", "updateSchedule",
    ]);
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

describe("correlations service", () => {
  test("exports admin correlation helpers", () => {
    expectMethods(correlations, [
      "list", "get", "getMitre", "addMitre", "autoMapMitre",
      "getEnrichment", "runEnrichment",
    ]);
  });
});

describe("clientCorrelations service", () => {
  test("exports client-safe correlation helpers", () => {
    expectMethods(clientCorrelations, ["list", "get"]);
  });
});

// ---------------------------------------------------------------------------
// dashboards
// ---------------------------------------------------------------------------

describe("dashboards service", () => {
  test("exports dashboard methods", () => {
    expectMethods(dashboards, ["soc", "client", "iocStats"]);
  });
});

// ---------------------------------------------------------------------------
// health
// ---------------------------------------------------------------------------

describe("health service", () => {
  test("exports health routes", () => {
    expectMethods(health, ["basic", "deep", "platform"]);
  });
});

// ---------------------------------------------------------------------------
// sigma
// ---------------------------------------------------------------------------

describe("sigma service", () => {
  test("exports Sigma rule and execution methods", () => {
    expectMethods(sigma, [
      "importRule", "listRules", "getRule", "updateRule",
      "enableRule", "disableRule", "runRule",
      "listExecutions", "getExecution", "listResults",
    ]);
  });
});

// ---------------------------------------------------------------------------
// source health
// ---------------------------------------------------------------------------

describe("sourceHealth service", () => {
  test("exports list", () => {
    expectMethods(sourceHealth, ["list"]);
  });
});

// ---------------------------------------------------------------------------
// enrichment
// ---------------------------------------------------------------------------

describe("enrichment service", () => {
  test("exports enrichment workflow methods", () => {
    expectMethods(enrichment, [
      "listProviders", "createProvider", "updateProvider",
      "run", "listResults", "getResult",
      "listAlertEnrichment", "runAlertEnrichment",
      "listCorrelationEnrichment", "runCorrelationEnrichment",
    ]);
  });
});

// ---------------------------------------------------------------------------
// audit
// ---------------------------------------------------------------------------

describe("audit service", () => {
  test("exports list", () => {
    expectMethods(audit, ["list"]);
  });
});
