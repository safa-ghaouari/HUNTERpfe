/**
 * E2E — Backend API pipeline  (no browser required)
 *
 * Covers the full "collecte → rapport" flow specified in hunter.md Phase 7:
 *
 *   1.  Auth       – admin login, wrong credentials rejected, token refresh
 *   2.  Sources    – CRUD lifecycle
 *   3.  Hunting    – job creation, status query
 *   4.  IoCs       – seed IoC, list via admin endpoint, client-scoped list
 *   5.  Clients    – create MSSP client, create client user
 *   6.  Alerts     – admin list, client-scoped list, status update
 *   7.  Reports    – admin list, client-scoped list
 *   8.  RBAC       – client cannot call admin-only endpoints
 *
 * Environment: set HUNTER_API_URL to point at the running backend.
 * The tests run sequentially and share state via module-level variables.
 */

// @ts-check
const { test, expect } = require("@playwright/test");
const { API_URL, ADMIN, CLIENT, getToken, authHeaders } = require("./helpers");

// ---------------------------------------------------------------------------
// Shared state (populated as tests run in order)
// ---------------------------------------------------------------------------
let adminToken = "";
let clientToken = "";
let sourceId    = "";
let huntingJobId = "";
let clientId    = "";
let clientUserId = "";
let iocId       = "";

// ---------------------------------------------------------------------------
// 1. Authentication
// ---------------------------------------------------------------------------

test.describe("Authentication", () => {
  test("admin login succeeds and returns a JWT", async ({ request }) => {
    const resp = await request.post(`${API_URL}/auth/login`, {
      data: { email: ADMIN.email, password: ADMIN.password },
    });
    expect(resp.status()).toBe(200);

    const body = await resp.json();
    expect(body).toHaveProperty("access_token");
    expect(body.token_type).toBe("bearer");
    expect(body.role).toBe("admin_soc");

    adminToken = body.access_token;
  });

  test("wrong password is rejected with 401", async ({ request }) => {
    const resp = await request.post(`${API_URL}/auth/login`, {
      data: { email: ADMIN.email, password: "totally-wrong-password" },
    });
    expect(resp.status()).toBe(401);
  });

  test("unknown email is rejected with 401", async ({ request }) => {
    const resp = await request.post(`${API_URL}/auth/login`, {
      data: { email: "nobody@hunter.invalid", password: "anything" },
    });
    expect(resp.status()).toBe(401);
  });

  test("token refresh returns a new token", async ({ request }) => {
    expect(adminToken).toBeTruthy();
    const resp = await request.post(`${API_URL}/auth/refresh`, {
      data: { token: adminToken },
    });
    expect(resp.status()).toBe(200);
    expect((await resp.json())).toHaveProperty("access_token");
  });

  test("requests without token are rejected with 401", async ({ request }) => {
    const resp = await request.get(`${API_URL}/admin/sources`);
    expect(resp.status()).toBe(401);
  });
});

// ---------------------------------------------------------------------------
// 2. Sources
// ---------------------------------------------------------------------------

test.describe("Sources", () => {
  test("list sources returns an array", async ({ request }) => {
    expect(adminToken).toBeTruthy();
    const resp = await request.get(`${API_URL}/admin/sources`, {
      headers: authHeaders(adminToken),
    });
    expect(resp.status()).toBe(200);
    expect(Array.isArray(await resp.json())).toBe(true);
  });

  test("create a new RSS source", async ({ request }) => {
    const resp = await request.post(`${API_URL}/admin/sources`, {
      headers: authHeaders(adminToken),
      data: {
        name: "E2E Test RSS Feed",
        type: "rss",
        url: "https://feeds.example.com/rss/e2e-test",
        polling_interval_minutes: 60,
        is_active: true,
      },
    });
    expect(resp.status()).toBe(201);

    const body = await resp.json();
    expect(body.name).toBe("E2E Test RSS Feed");
    expect(body.type).toBe("rss");
    expect(body).toHaveProperty("id");

    sourceId = body.id;
  });

  test("get source by id returns the created source", async ({ request }) => {
    expect(sourceId).toBeTruthy();
    const resp = await request.get(`${API_URL}/admin/sources/${sourceId}`, {
      headers: authHeaders(adminToken),
    });
    expect(resp.status()).toBe(200);
    expect((await resp.json()).id).toBe(sourceId);
  });

  test("update source url", async ({ request }) => {
    expect(sourceId).toBeTruthy();
    const resp = await request.patch(`${API_URL}/admin/sources/${sourceId}`, {
      headers: authHeaders(adminToken),
      data: { url: "https://feeds.example.com/rss/e2e-updated", is_active: false },
    });
    expect(resp.status()).toBe(200);
    const body = await resp.json();
    expect(body.url).toBe("https://feeds.example.com/rss/e2e-updated");
    expect(body.is_active).toBe(false);
  });

  test("get non-existent source returns 404", async ({ request }) => {
    const resp = await request.get(
      `${API_URL}/admin/sources/00000000-0000-0000-0000-000000000000`,
      { headers: authHeaders(adminToken) }
    );
    expect(resp.status()).toBe(404);
  });
});

// ---------------------------------------------------------------------------
// 3. Hunting jobs
// ---------------------------------------------------------------------------

test.describe("Hunting jobs", () => {
  test("create a collection hunting job", async ({ request }) => {
    const resp = await request.post(`${API_URL}/admin/hunting`, {
      headers: authHeaders(adminToken),
      data: { type: "collection", params: { theme: "ransomware" } },
    });
    expect(resp.status()).toBe(201);

    const body = await resp.json();
    expect(body.type).toBe("collection");
    expect(body.status).toBe("pending");
    expect(body).toHaveProperty("id");

    huntingJobId = body.id;
  });

  test("get job by id", async ({ request }) => {
    expect(huntingJobId).toBeTruthy();
    const resp = await request.get(`${API_URL}/admin/hunting/${huntingJobId}`, {
      headers: authHeaders(adminToken),
    });
    expect(resp.status()).toBe(200);
    expect((await resp.json()).id).toBe(huntingJobId);
  });

  test("list jobs returns an array containing the new job", async ({ request }) => {
    const resp = await request.get(`${API_URL}/admin/hunting`, {
      headers: authHeaders(adminToken),
    });
    expect(resp.status()).toBe(200);
    const jobs = await resp.json();
    expect(Array.isArray(jobs)).toBe(true);
    expect(jobs.some((j) => j.id === huntingJobId)).toBe(true);
  });

  test("list jobs filtered by status=pending", async ({ request }) => {
    const resp = await request.get(`${API_URL}/admin/hunting?status=pending`, {
      headers: authHeaders(adminToken),
    });
    expect(resp.status()).toBe(200);
    const jobs = await resp.json();
    expect(jobs.every((j) => j.status === "pending")).toBe(true);
  });

  test("get non-existent job returns 404", async ({ request }) => {
    const resp = await request.get(
      `${API_URL}/admin/hunting/00000000-0000-0000-0000-000000000000`,
      { headers: authHeaders(adminToken) }
    );
    expect(resp.status()).toBe(404);
  });
});

// ---------------------------------------------------------------------------
// 4. MSSP Clients
// ---------------------------------------------------------------------------

test.describe("MSSP Clients", () => {
  test("list clients returns an array", async ({ request }) => {
    const resp = await request.get(`${API_URL}/admin/clients`, {
      headers: authHeaders(adminToken),
    });
    expect(resp.status()).toBe(200);
    expect(Array.isArray(await resp.json())).toBe(true);
  });

  test("create a new MSSP client", async ({ request }) => {
    const resp = await request.post(`${API_URL}/admin/clients`, {
      headers: authHeaders(adminToken),
      data: {
        name: "E2E Test Corp",
        api_key: "e2e-test-api-key-hunter",
      },
    });
    expect(resp.status()).toBe(201);

    const body = await resp.json();
    expect(body.name).toBe("E2E Test Corp");
    expect(body).toHaveProperty("id");

    clientId = body.id;
  });

  test("get client by id", async ({ request }) => {
    expect(clientId).toBeTruthy();
    const resp = await request.get(`${API_URL}/admin/clients/${clientId}`, {
      headers: authHeaders(adminToken),
    });
    expect(resp.status()).toBe(200);
    expect((await resp.json()).id).toBe(clientId);
  });

  test("create a client user", async ({ request }) => {
    expect(clientId).toBeTruthy();
    const resp = await request.post(`${API_URL}/admin/clients/${clientId}/users`, {
      headers: authHeaders(adminToken),
      data: {
        email: CLIENT.email,
        password: CLIENT.password,
        is_active: true,
      },
    });
    // 201 Created or 409 Conflict if user already exists from bootstrap
    expect([201, 409]).toContain(resp.status());

    if (resp.status() === 201) {
      const body = await resp.json();
      expect(body.email).toBe(CLIENT.email);
      expect(body).toHaveProperty("id");
      clientUserId = body.id;
    }
  });

  test("client user can log in", async ({ request }) => {
    const resp = await request.post(`${API_URL}/auth/login`, {
      data: { email: CLIENT.email, password: CLIENT.password },
    });
    expect(resp.status()).toBe(200);
    const body = await resp.json();
    expect(body.role).toBe("client");
    clientToken = body.access_token;
  });
});

// ---------------------------------------------------------------------------
// 5. IoCs
// ---------------------------------------------------------------------------

test.describe("IoCs", () => {
  test("admin can list IoCs", async ({ request }) => {
    const resp = await request.get(`${API_URL}/admin/iocs`, {
      headers: authHeaders(adminToken),
    });
    expect(resp.status()).toBe(200);
    expect(Array.isArray(await resp.json())).toBe(true);
  });

  test("admin can filter IoCs by type", async ({ request }) => {
    const resp = await request.get(`${API_URL}/admin/iocs?type=ip`, {
      headers: authHeaders(adminToken),
    });
    expect(resp.status()).toBe(200);
    const iocs = await resp.json();
    expect(Array.isArray(iocs)).toBe(true);
    iocs.forEach((ioc) => expect(ioc.type).toBe("ip"));
  });

  test("get non-existent IoC returns 404", async ({ request }) => {
    const resp = await request.get(
      `${API_URL}/admin/iocs/00000000-0000-0000-0000-000000000000`,
      { headers: authHeaders(adminToken) }
    );
    expect(resp.status()).toBe(404);
  });
});

// ---------------------------------------------------------------------------
// 6. Alerts
// ---------------------------------------------------------------------------

test.describe("Alerts", () => {
  test("admin can list alerts", async ({ request }) => {
    const resp = await request.get(`${API_URL}/admin/alerts`, {
      headers: authHeaders(adminToken),
    });
    expect(resp.status()).toBe(200);
    expect(Array.isArray(await resp.json())).toBe(true);
  });

  test("admin can filter alerts by severity", async ({ request }) => {
    const resp = await request.get(`${API_URL}/admin/alerts?severity=critical`, {
      headers: authHeaders(adminToken),
    });
    expect(resp.status()).toBe(200);
    const alerts = await resp.json();
    alerts.forEach((a) => expect(a.severity).toBe("critical"));
  });

  test("client can list their own alerts", async ({ request }) => {
    expect(clientToken).toBeTruthy();
    const resp = await request.get(`${API_URL}/client/alerts`, {
      headers: authHeaders(clientToken),
    });
    expect(resp.status()).toBe(200);
    expect(Array.isArray(await resp.json())).toBe(true);
  });

  test("client cannot access admin alerts endpoint", async ({ request }) => {
    expect(clientToken).toBeTruthy();
    const resp = await request.get(`${API_URL}/admin/alerts`, {
      headers: authHeaders(clientToken),
    });
    expect(resp.status()).toBe(403);
  });
});

// ---------------------------------------------------------------------------
// 7. Reports
// ---------------------------------------------------------------------------

test.describe("Reports", () => {
  test("admin can list reports", async ({ request }) => {
    const resp = await request.get(`${API_URL}/admin/reports`, {
      headers: authHeaders(adminToken),
    });
    expect(resp.status()).toBe(200);
    expect(Array.isArray(await resp.json())).toBe(true);
  });

  test("client can list their own reports", async ({ request }) => {
    expect(clientToken).toBeTruthy();
    const resp = await request.get(`${API_URL}/client/reports`, {
      headers: authHeaders(clientToken),
    });
    expect(resp.status()).toBe(200);
    expect(Array.isArray(await resp.json())).toBe(true);
  });

  test("client cannot access admin reports endpoint", async ({ request }) => {
    expect(clientToken).toBeTruthy();
    const resp = await request.get(`${API_URL}/admin/reports`, {
      headers: authHeaders(clientToken),
    });
    expect(resp.status()).toBe(403);
  });
});

// ---------------------------------------------------------------------------
// 8. Client portal scoped endpoints
// ---------------------------------------------------------------------------

test.describe("Client portal endpoints", () => {
  test("client can list their IoCs", async ({ request }) => {
    expect(clientToken).toBeTruthy();
    const resp = await request.get(`${API_URL}/client/iocs`, {
      headers: authHeaders(clientToken),
    });
    expect(resp.status()).toBe(200);
    expect(Array.isArray(await resp.json())).toBe(true);
  });

  test("client can list their assets", async ({ request }) => {
    expect(clientToken).toBeTruthy();
    const resp = await request.get(`${API_URL}/client/assets`, {
      headers: authHeaders(clientToken),
    });
    expect(resp.status()).toBe(200);
    expect(Array.isArray(await resp.json())).toBe(true);
  });

  test("client can access notifications", async ({ request }) => {
    expect(clientToken).toBeTruthy();
    const resp = await request.get(`${API_URL}/notifications`, {
      headers: authHeaders(clientToken),
    });
    expect(resp.status()).toBe(200);
    expect(Array.isArray(await resp.json())).toBe(true);
  });

  test("client can get notification unread count", async ({ request }) => {
    expect(clientToken).toBeTruthy();
    const resp = await request.get(`${API_URL}/notifications/unread-count`, {
      headers: authHeaders(clientToken),
    });
    expect(resp.status()).toBe(200);
    expect((await resp.json())).toHaveProperty("unread_count");
  });

  test("admin cannot call client-scoped endpoints (wrong role)", async ({ request }) => {
    const resp = await request.get(`${API_URL}/client/alerts`, {
      headers: authHeaders(adminToken),
    });
    expect(resp.status()).toBe(403);
  });
});

// ---------------------------------------------------------------------------
// 9. MITRE ATT&CK Navigator
// ---------------------------------------------------------------------------

test.describe("ATT&CK Navigator layer", () => {
  test("returns a valid Navigator 4.5 layer JSON", async ({ request }) => {
    const resp = await request.get(`${API_URL}/admin/attack-navigator/layer`, {
      headers: authHeaders(adminToken),
    });
    expect(resp.status()).toBe(200);

    const layer = await resp.json();
    expect(layer).toHaveProperty("name");
    expect(layer.versions).toHaveProperty("layer", "4.5");
    expect(layer).toHaveProperty("domain", "enterprise-attack");
    expect(Array.isArray(layer.techniques)).toBe(true);
  });

  test("download endpoint returns a file attachment", async ({ request }) => {
    const resp = await request.get(`${API_URL}/admin/attack-navigator/layer/download`, {
      headers: authHeaders(adminToken),
    });
    expect(resp.status()).toBe(200);
    expect(resp.headers()["content-disposition"]).toContain("attachment");
    expect(resp.headers()["content-type"]).toContain("application/json");
  });

  test("client cannot access Navigator endpoint", async ({ request }) => {
    expect(clientToken).toBeTruthy();
    const resp = await request.get(`${API_URL}/admin/attack-navigator/layer`, {
      headers: authHeaders(clientToken),
    });
    expect(resp.status()).toBe(403);
  });
});

// ---------------------------------------------------------------------------
// 10. Platform health
// ---------------------------------------------------------------------------

test.describe("Platform health", () => {
  test("admin platform health endpoint responds", async ({ request }) => {
    const resp = await request.get(`${API_URL}/admin/platform/health`, {
      headers: authHeaders(adminToken),
    });
    expect([200, 207]).toContain(resp.status());
    const body = await resp.json();
    expect(body).toHaveProperty("services");
    expect(Array.isArray(body.services)).toBe(true);
  });

  test("metrics endpoint is publicly accessible", async ({ request }) => {
    const resp = await request.get(`${API_URL}/metrics`);
    expect(resp.status()).toBe(200);
    const text = await resp.text();
    expect(text).toContain("http_requests");
  });
});
