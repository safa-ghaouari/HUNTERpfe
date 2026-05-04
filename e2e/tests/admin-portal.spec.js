/**
 * E2E — Admin portal browser navigation
 *
 * Verifies that an authenticated admin_soc user can navigate the full sidebar
 * and that each section loads without a crash.  Tests also confirm RBAC: the
 * admin portal must be unreachable by a client user.
 *
 * Requires: React frontend + FastAPI backend running.
 */

// @ts-check
const { test, expect } = require("@playwright/test");
const { ADMIN, CLIENT } = require("./helpers");

const UI_URL = process.env.HUNTER_UI_URL || "http://localhost:3002";

// ---------------------------------------------------------------------------
// Shared login helpers
// ---------------------------------------------------------------------------

async function loginAsAdmin(page) {
  await page.goto(`${UI_URL}/login`);
  await page.waitForSelector('#login-email', { timeout: 30_000 });
  await page.fill('#login-email', ADMIN.email);
  await page.fill('#login-password', ADMIN.password);
  await page.click('button[type="submit"]');
  await page.waitForURL(/\/admin\/dashboard/, { timeout: 30_000 });
  // Wait for nav items to be rendered before any test interaction
  await page.waitForSelector('.portal-nav__item', { timeout: 15_000 });
}

async function loginAsClient(page) {
  await page.goto(`${UI_URL}/login`);
  await page.waitForSelector('#login-email', { timeout: 30_000 });
  await page.fill('#login-email', CLIENT.email);
  await page.fill('#login-password', CLIENT.password);
  await page.click('button[type="submit"]');
  await page.waitForURL(/\/client\/dashboard/, { timeout: 30_000 });
}

// ---------------------------------------------------------------------------
// 1. Portal chrome
// ---------------------------------------------------------------------------

test.describe("Admin portal — chrome", () => {
  test.beforeEach(async ({ page }) => {
    await loginAsAdmin(page);
  });

  test("sidebar renders the HUNTER brand", async ({ page }) => {
    await expect(page.locator(".portal-brand__title")).toHaveText("HUNTER");
  });

  test("sidebar shows the admin role badge", async ({ page }) => {
    const badge = page.locator(".portal-role-badge");
    await expect(badge).toBeVisible();
    await expect(badge).toContainText(/admin/i);
  });

  test("Overview nav item is active on /admin/dashboard", async ({ page }) => {
    const activeItem = page.locator(".portal-nav__item.is-active");
    await expect(activeItem).toBeVisible();
    await expect(activeItem.locator(".portal-nav__label")).toContainText(/Overview/i);
  });

  test("logout button is present in sidebar footer", async ({ page }) => {
    await expect(page.locator(".portal-logout")).toBeVisible();
  });

  test("theme toggle button is present", async ({ page }) => {
    await expect(page.locator(".portal-theme-toggle")).toBeVisible();
  });

  test("topbar breadcrumb shows HUNTER and current section", async ({ page }) => {
    await expect(page.locator(".topbar-breadcrumb")).toBeVisible();
    await expect(page.locator(".topbar-breadcrumb")).toContainText("HUNTER");
  });
});

// ---------------------------------------------------------------------------
// 2. Sidebar navigation — each section renders without error
// ---------------------------------------------------------------------------

test.describe("Admin portal — section navigation", () => {
  test.beforeEach(async ({ page }) => {
    await loginAsAdmin(page);
  });

  // Map: nav label → expected URL fragment
  const SECTIONS = [
    { label: "Overview",       url: "dashboard" },
    { label: "Launch Center",  url: "launch" },
    { label: "Clients",        url: "clients" },
    { label: "Sources",        url: "sources" },
    { label: "Collections",    url: "collections" },
    { label: "Hunting Jobs",   url: "jobs" },
    { label: "IoC Center",     url: "iocs" },
    { label: "Alerts",         url: "alerts" },
    { label: "Reports",        url: "reports" },
    { label: "Platform",       url: "platform" },
  ];

  for (const { label, url } of SECTIONS) {
    test(`clicking "${label}" navigates to /admin/${url}`, async ({ page }) => {
      const navItem = page.locator(`.portal-nav__item:has-text("${label}")`).first();
      await navItem.click();
      await expect(page).toHaveURL(new RegExp(`/admin/${url}`), { timeout: 15_000 });

      // The clicked item should be active
      await expect(navItem).toHaveClass(/is-active/);

      // The main content area should be visible and not show a crash
      await expect(page.locator(".portal-main")).toBeVisible();
    });
  }
});

// ---------------------------------------------------------------------------
// 3. Dashboard stat cards
// ---------------------------------------------------------------------------

test.describe("Admin portal — dashboard", () => {
  test.beforeEach(async ({ page }) => {
    await loginAsAdmin(page);
  });

  test("dashboard renders the portal-page-grid container", async ({ page }) => {
    await expect(page.locator(".portal-page-grid")).toBeVisible({ timeout: 15_000 });
  });

  test("dashboard renders at least one stat card or panel", async ({ page }) => {
    const hasStatCard = await page.locator(".stat-card, .portal-stat-card, .panel").first().isVisible({ timeout: 10_000 }).catch(() => false);
    expect(hasStatCard).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// 4. Sources section
// ---------------------------------------------------------------------------

test.describe("Admin portal — Sources", () => {
  test.beforeEach(async ({ page }) => {
    await loginAsAdmin(page);
    await page.click('.portal-nav__item:has-text("Sources")');
    await page.waitForURL(/\/admin\/sources/, { timeout: 15_000 });
  });

  test("Sources panel renders with a heading", async ({ page }) => {
    await expect(page.locator(".portal-page-header h1, .portal-page-header")).toBeVisible({ timeout: 10_000 });
  });

  test("Sources panel has an '+ Add source' button", async ({ page }) => {
    await expect(page.locator("button:has-text('Add source')")).toBeVisible({ timeout: 10_000 });
  });
});

// ---------------------------------------------------------------------------
// 5. Alerts section
// ---------------------------------------------------------------------------

test.describe("Admin portal — Alerts", () => {
  test.beforeEach(async ({ page }) => {
    await loginAsAdmin(page);
    await page.click('.portal-nav__item:has-text("Alerts")');
    await page.waitForURL(/\/admin\/alerts/, { timeout: 15_000 });
  });

  test("Alerts section renders a panel", async ({ page }) => {
    await expect(page.locator(".panel, .portal-page-grid")).toBeVisible({ timeout: 10_000 });
  });

  test("Alerts section header is visible", async ({ page }) => {
    await expect(page.locator(".portal-page-header")).toBeVisible({ timeout: 10_000 });
  });
});

// ---------------------------------------------------------------------------
// 6. Reports section
// ---------------------------------------------------------------------------

test.describe("Admin portal — Reports", () => {
  test.beforeEach(async ({ page }) => {
    await loginAsAdmin(page);
    await page.click('.portal-nav__item:has-text("Reports")');
    await page.waitForURL(/\/admin\/reports/, { timeout: 15_000 });
  });

  test("Reports section renders without error", async ({ page }) => {
    await expect(page.locator(".portal-main")).toBeVisible();
    const errorOverlay = await page.locator(".error-overlay, [data-testid='error']").count();
    expect(errorOverlay).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// 7. RBAC — client cannot access admin portal
// ---------------------------------------------------------------------------

test.describe("Admin portal — RBAC", () => {
  test("client user is bounced away from /admin/dashboard", async ({ page }) => {
    await loginAsClient(page);

    // Direct navigation attempt to admin area — PrivateRoute rejects, Login redirects back to client portal
    await page.goto(`${UI_URL}/admin/dashboard`);
    await expect(page).toHaveURL(/\/client\/dashboard/, { timeout: 15_000 });
  });

  test("client user is bounced away from /admin/sources", async ({ page }) => {
    await loginAsClient(page);
    await page.goto(`${UI_URL}/admin/sources`);
    await expect(page).toHaveURL(/\/client\/dashboard/, { timeout: 15_000 });
  });
});

// ---------------------------------------------------------------------------
// 8. Logout from admin portal
// ---------------------------------------------------------------------------

test.describe("Admin portal — logout", () => {
  test("clicking the logout button redirects to /login", async ({ page }) => {
    await loginAsAdmin(page);
    await page.click(".portal-logout", { timeout: 10_000 });
    await expect(page).toHaveURL(/\/login/, { timeout: 15_000 });
  });

  test("after logout, the admin portal is no longer accessible", async ({ page }) => {
    await loginAsAdmin(page);
    await page.click(".portal-logout");
    await page.waitForURL(/\/login/);

    await page.goto(`${UI_URL}/admin/dashboard`);
    await expect(page).toHaveURL(/\/login/, { timeout: 10_000 });
  });
});
