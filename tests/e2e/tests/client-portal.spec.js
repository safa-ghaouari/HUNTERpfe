/**
 * E2E — Client portal browser navigation
 *
 * Verifies that an authenticated client user can navigate all sections of the
 * client portal and that each section renders without errors.  Also confirms
 * RBAC: the client portal sections must be unreachable by admin users.
 *
 * Requires: React frontend + FastAPI backend running.
 */

// @ts-check
const { test, expect } = require("@playwright/test");
const { ADMIN, CLIENT } = require("./helpers");

const UI_URL = process.env.HUNTER_UI_URL || "http://localhost:3002";

// ---------------------------------------------------------------------------
// Login helpers
// ---------------------------------------------------------------------------

async function loginAsClient(page) {
  await page.goto(`${UI_URL}/login`);
  await page.waitForSelector('#hs-email', { timeout: 30_000 });
  await page.fill('#hs-email', CLIENT.email);
  await page.fill('#hs-password', CLIENT.password);
  await page.click('button[type="submit"]');
  await expect(page).toHaveURL(/\/client\/dashboard/, { timeout: 30_000 });
  // Wait for nav items to be rendered before any test interaction
  await page.waitForSelector('.portal-nav__item', { timeout: 15_000 });
}

async function loginAsAdmin(page) {
  await page.goto(`${UI_URL}/login`);
  await page.waitForSelector('#hs-email', { timeout: 30_000 });
  await page.fill('#hs-email', ADMIN.email);
  await page.fill('#hs-password', ADMIN.password);
  await page.click('button[type="submit"]');
  await expect(page).toHaveURL(/\/admin\/dashboard/, { timeout: 30_000 });
}

// ---------------------------------------------------------------------------
// 1. Portal chrome
// ---------------------------------------------------------------------------

test.describe("Client portal — chrome", () => {
  test.beforeEach(async ({ page }) => {
    await loginAsClient(page);
  });

  test("sidebar renders the HUNTER brand", async ({ page }) => {
    await expect(page.locator(".portal-brand__title")).toHaveText("HUNTER");
  });

  test("sidebar shows a client role badge", async ({ page }) => {
    const badge = page.locator(".portal-role-badge");
    await expect(badge).toBeVisible();
    await expect(badge).toContainText(/client/i);
  });

  test("Overview nav item is active on /client/dashboard", async ({ page }) => {
    const activeItem = page.locator(".portal-nav__item.is-active");
    await expect(activeItem).toBeVisible();
    await expect(activeItem.locator(".portal-nav__label")).toContainText(/Overview/i);
  });

  test("logout button is present in sidebar footer", async ({ page }) => {
    await expect(page.locator(".portal-logout")).toBeVisible();
  });

  test("user email is shown in the user card", async ({ page }) => {
    const userCard = page.locator(".portal-user-card");
    await expect(userCard).toBeVisible();
    await expect(userCard).toContainText(CLIENT.email);
  });
});

// ---------------------------------------------------------------------------
// 2. Sidebar navigation — each section renders without error
// ---------------------------------------------------------------------------

test.describe("Client portal — section navigation", () => {
  test.beforeEach(async ({ page }) => {
    await loginAsClient(page);
  });

  const SECTIONS = [
    { label: "Overview",      url: "dashboard" },
    { label: "My Alerts",     url: "alerts" },
    { label: "Reports",       url: "reports" },
    { label: "Threat Intel",  url: "iocs" },
    { label: "Assets",        url: "assets" },
    { label: "Notifications", url: "notifications" },
  ];

  for (const { label, url } of SECTIONS) {
    test(`clicking "${label}" navigates to /client/${url}`, async ({ page }) => {
      const navItem = page.locator(`.portal-nav__item:has-text("${label}")`).first();
      await navItem.click();
      await expect(page).toHaveURL(new RegExp(`/client/${url}`), { timeout: 15_000 });

      // Clicked item should be active
      await expect(navItem).toHaveClass(/is-active/);

      // Main content area should render
      await expect(page.locator(".portal-main")).toBeVisible();
    });
  }
});

// ---------------------------------------------------------------------------
// 3. Client dashboard overview
// ---------------------------------------------------------------------------

test.describe("Client portal — dashboard", () => {
  test.beforeEach(async ({ page }) => {
    await loginAsClient(page);
  });

  test("dashboard renders the portal-page-grid container", async ({ page }) => {
    await expect(page.locator(".portal-page-grid")).toBeVisible({ timeout: 15_000 });
  });

  test("dashboard page header shows 'Security Overview'", async ({ page }) => {
    await expect(page.locator(".portal-page-header h1")).toContainText(/Security Overview|Overview/i, { timeout: 15_000 });
  });
});

// ---------------------------------------------------------------------------
// 4. Alerts section
// ---------------------------------------------------------------------------

test.describe("Client portal — Alerts", () => {
  test.beforeEach(async ({ page }) => {
    await loginAsClient(page);
    await page.click('.portal-nav__item:has-text("My Alerts")');
    await page.waitForURL(/\/client\/alerts/, { timeout: 15_000 });
  });

  test("Alerts section renders a panel or page header", async ({ page }) => {
    await expect(
      page.locator(".panel, .portal-page-header, .portal-page-grid").first()
    ).toBeVisible({ timeout: 10_000 });
  });

  test("Alerts section contains a table or empty state", async ({ page }) => {
    const el = page.locator(".data-table, .empty-state, table, .portal-empty-state");
    await expect(el.first()).toBeVisible({ timeout: 10_000 });
  });
});

// ---------------------------------------------------------------------------
// 5. Reports section
// ---------------------------------------------------------------------------

test.describe("Client portal — Reports", () => {
  test.beforeEach(async ({ page }) => {
    await loginAsClient(page);
    await page.click('.portal-nav__item:has-text("Reports")');
    await page.waitForURL(/\/client\/reports/, { timeout: 15_000 });
  });

  test("Reports section renders without error", async ({ page }) => {
    await expect(page.locator(".portal-main")).toBeVisible();
    const errorOverlays = await page.locator(".error-overlay, [data-testid='error']").count();
    expect(errorOverlays).toBe(0);
  });

  test("Reports page header is visible", async ({ page }) => {
    await expect(page.locator(".portal-page-header")).toBeVisible({ timeout: 10_000 });
  });
});

// ---------------------------------------------------------------------------
// 6. Threat Intel (IoCs) section
// ---------------------------------------------------------------------------

test.describe("Client portal — Threat Intel", () => {
  test.beforeEach(async ({ page }) => {
    await loginAsClient(page);
    await page.click('.portal-nav__item:has-text("Threat Intel")');
    await page.waitForURL(/\/client\/iocs/, { timeout: 15_000 });
  });

  test("IoC section renders without error", async ({ page }) => {
    await expect(page.locator(".portal-main")).toBeVisible();
  });

  test("IoC section has a page header", async ({ page }) => {
    await expect(page.locator(".portal-page-header")).toBeVisible({ timeout: 10_000 });
  });

  test("Threat Intel keeps the full client sidebar", async ({ page }) => {
    await expect(page.locator('.portal-nav__item:has-text("Correlations")')).toBeVisible();
    await expect(page.locator('.portal-nav__item:has-text("Recommendations")')).toBeVisible();
    await expect(page.locator(".portal-nav__item.is-active")).toContainText("Threat Intel");
  });
});

// ---------------------------------------------------------------------------
// 7. Assets section
// ---------------------------------------------------------------------------

test.describe("Client portal — Assets", () => {
  test.beforeEach(async ({ page }) => {
    await loginAsClient(page);
    await page.click('.portal-nav__item:has-text("Assets")');
    await page.waitForURL(/\/client\/assets/, { timeout: 15_000 });
  });

  test("Assets section renders without error", async ({ page }) => {
    await expect(page.locator(".portal-main")).toBeVisible();
  });

  test("Assets section page header is visible", async ({ page }) => {
    await expect(page.locator(".portal-page-header")).toBeVisible({ timeout: 10_000 });
  });
});

// ---------------------------------------------------------------------------
// 8. Notifications section
// ---------------------------------------------------------------------------

test.describe("Client portal — Notifications", () => {
  test.beforeEach(async ({ page }) => {
    await loginAsClient(page);
    await page.click('.portal-nav__item:has-text("Notifications")');
    await page.waitForURL(/\/client\/notifications/, { timeout: 15_000 });
  });

  test("Notifications section renders without error", async ({ page }) => {
    await expect(page.locator(".portal-main")).toBeVisible();
  });

  test("Notifications panel or empty state is visible", async ({ page }) => {
    const el = page.locator(".panel, .empty-state, .portal-empty-state, .notification-list");
    await expect(el.first()).toBeVisible({ timeout: 10_000 });
  });

  test("Notifications keeps the full client sidebar", async ({ page }) => {
    await expect(page.locator('.portal-nav__item:has-text("Correlations")')).toBeVisible();
    await expect(page.locator('.portal-nav__item:has-text("Recommendations")')).toBeVisible();
    await expect(page.locator(".portal-nav__item.is-active")).toContainText("Notifications");
  });
});

// ---------------------------------------------------------------------------
// 9. RBAC — admin cannot access client portal sections
// ---------------------------------------------------------------------------

test.describe("Client portal — RBAC", () => {
  test("admin user is bounced away from /client/dashboard", async ({ page }) => {
    await loginAsAdmin(page);
    await page.goto(`${UI_URL}/client/dashboard`);
    // PrivateRoute rejects, Login redirects admin back to admin portal
    await expect(page).toHaveURL(/\/admin\/dashboard/, { timeout: 15_000 });
  });

  test("admin user is bounced away from /client/alerts", async ({ page }) => {
    await loginAsAdmin(page);
    await page.goto(`${UI_URL}/client/alerts`);
    await expect(page).toHaveURL(/\/admin\/dashboard/, { timeout: 15_000 });
  });

  test("unauthenticated user is redirected to /login when accessing /client/reports", async ({ page }) => {
    await page.goto(`${UI_URL}/login`);
    await page.evaluate(() => localStorage.clear());
    await page.goto(`${UI_URL}/client/reports`);
    await expect(page).toHaveURL(/\/login/, { timeout: 10_000 });
  });
});

// ---------------------------------------------------------------------------
// 10. Logout from client portal
// ---------------------------------------------------------------------------

test.describe("Client portal — logout", () => {
  test("clicking the logout button redirects to /login", async ({ page }) => {
    await loginAsClient(page);
    await page.click(".portal-logout", { timeout: 10_000 });
    await expect(page).toHaveURL(/\/login/, { timeout: 15_000 });
  });

  test("after logout, the client portal is no longer accessible", async ({ page }) => {
    await loginAsClient(page);
    await page.click(".portal-logout");
    await page.waitForURL(/\/login/);

    await page.goto(`${UI_URL}/client/dashboard`);
    await expect(page).toHaveURL(/\/login/, { timeout: 10_000 });
  });
});
