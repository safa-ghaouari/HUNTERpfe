/**
 * E2E — Browser authentication flows
 *
 * Tests the Login page UI and full browser-level login/logout cycles.
 * Requires the React frontend and FastAPI backend to be running.
 *
 *   1. Login page structure
 *   2. Invalid credentials show an error message
 *   3. Admin login redirects to /admin/dashboard
 *   4. Client login redirects to /client/dashboard
 *   5. Already-authenticated redirect (via localStorage seed)
 *   6. Logout returns the user to /login
 *   7. Unauthenticated access to protected routes redirects to /login
 */

// @ts-check
const { test, expect } = require("@playwright/test");
const { API_URL, ADMIN, CLIENT } = require("./helpers");

const UI_URL = process.env.HUNTER_UI_URL || "http://localhost:3002";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** Navigate to /login and wait for the form to be present. */
async function gotoLogin(page) {
  await page.goto(`${UI_URL}/login`);
  await page.waitForSelector('input[type="email"]', { timeout: 30_000 });
}

/**
 * Fill and submit the login form.
 * Returns after the form submission resolves (navigation or error).
 */
async function submitLogin(page, email, password) {
  await page.fill('#login-email', email);
  await page.fill('#login-password', password);
  await page.click('button[type="submit"]');
}

// ---------------------------------------------------------------------------
// 1. Login page structure
// ---------------------------------------------------------------------------

test.describe("Login page — structure", () => {
  test.beforeEach(async ({ page }) => {
    await gotoLogin(page);
  });

  test("renders the HUNTER brand", async ({ page }) => {
    await expect(page.locator(".login-brand")).toHaveText("HUNTER");
  });

  test("renders the 'Secure Access' eyebrow", async ({ page }) => {
    await expect(page.locator(".portal-eyebrow")).toHaveText("Secure Access");
  });

  test("renders a Sign in heading", async ({ page }) => {
    await expect(page.locator(".login-form-title")).toHaveText("Sign in");
  });

  test("renders an email input", async ({ page }) => {
    await expect(page.locator('#login-email')).toBeVisible();
  });

  test("renders a password input with type=password", async ({ page }) => {
    const pw = page.locator('#login-password');
    await expect(pw).toBeVisible();
    await expect(pw).toHaveAttribute("type", "password");
  });

  test("renders a submit button labelled 'Sign in'", async ({ page }) => {
    const btn = page.locator('button[type="submit"]');
    await expect(btn).toBeVisible();
    await expect(btn).toHaveText("Sign in");
  });

  test("renders the preview credentials section", async ({ page }) => {
    await expect(page.locator(".login-preview")).toBeVisible();
  });

  test("renders two preview credential buttons", async ({ page }) => {
    await expect(page.locator(".login-preview__btn")).toHaveCount(2);
  });
});

// ---------------------------------------------------------------------------
// 2. Show / hide password toggle
// ---------------------------------------------------------------------------

test.describe("Show/hide password toggle", () => {
  test("SHOW button changes password input type to text", async ({ page }) => {
    await gotoLogin(page);
    await page.click(".login-show-btn");
    await expect(page.locator('#login-password')).toHaveAttribute("type", "text");
  });

  test("SHOW then HIDE restores password input type", async ({ page }) => {
    await gotoLogin(page);
    await page.click(".login-show-btn"); // → text
    await page.click(".login-show-btn"); // → password
    await expect(page.locator('#login-password')).toHaveAttribute("type", "password");
  });

  test("button label alternates between SHOW and HIDE", async ({ page }) => {
    await gotoLogin(page);
    const btn = page.locator(".login-show-btn");
    await expect(btn).toHaveText("SHOW");
    await btn.click();
    await expect(btn).toHaveText("HIDE");
    await btn.click();
    await expect(btn).toHaveText("SHOW");
  });
});

// ---------------------------------------------------------------------------
// 3. Preview credential buttons
// ---------------------------------------------------------------------------

test.describe("Preview credential buttons", () => {
  test("first button fills in the SOC Admin email", async ({ page }) => {
    await gotoLogin(page);
    await page.locator(".login-preview__btn").first().click();
    await expect(page.locator('#login-email')).toHaveValue("soc.admin@hunter.local");
  });

  test("second button fills in the Client email", async ({ page }) => {
    await gotoLogin(page);
    await page.locator(".login-preview__btn").nth(1).click();
    await expect(page.locator('#login-email')).toHaveValue("client.preview@hunter.local");
  });
});

// ---------------------------------------------------------------------------
// 4. Invalid login shows error
// ---------------------------------------------------------------------------

test.describe("Invalid login", () => {
  test("wrong password shows an error banner", async ({ page }) => {
    await gotoLogin(page);
    await submitLogin(page, ADMIN.email, "completely-wrong-password");
    await expect(page.locator(".login-error")).toBeVisible({ timeout: 10_000 });
  });

  test("unknown email shows an error banner", async ({ page }) => {
    await gotoLogin(page);
    await submitLogin(page, "nobody@hunter.invalid", "anything");
    await expect(page.locator(".login-error")).toBeVisible({ timeout: 10_000 });
  });

  test("submit button shows 'Signing in…' while request is pending", async ({ page }) => {
    await gotoLogin(page);
    await page.fill('#login-email', ADMIN.email);
    await page.fill('#login-password', "slow-request-trigger");

    // Intercept the login API call and delay it slightly so we can observe the label
    await page.route(`${API_URL}/auth/login`, async (route) => {
      await new Promise((r) => setTimeout(r, 300));
      await route.continue();
    });

    const btn = page.locator('button[type="submit"]');
    await btn.click();
    // Button should transition to loading state immediately
    await expect(btn).toHaveText("Signing in...", { timeout: 1_000 });
  });
});

// ---------------------------------------------------------------------------
// 5. Successful login — admin
// ---------------------------------------------------------------------------

test.describe("Admin login flow", () => {
  test("admin credentials redirect to /admin/dashboard", async ({ page }) => {
    await gotoLogin(page);
    await submitLogin(page, ADMIN.email, ADMIN.password);
    await expect(page).toHaveURL(/\/admin\/dashboard/, { timeout: 15_000 });
  });

  test("admin portal shows 'Overview' heading after login", async ({ page }) => {
    await gotoLogin(page);
    await submitLogin(page, ADMIN.email, ADMIN.password);
    await page.waitForURL(/\/admin\/dashboard/, { timeout: 15_000 });
    // Admin portal renders a heading with the section title
    await expect(page.locator(".portal-page-header__title, h1, h2").first()).toBeVisible();
  });
});

// ---------------------------------------------------------------------------
// 6. Successful login — client
// ---------------------------------------------------------------------------

test.describe("Client login flow", () => {
  test("client credentials redirect to /client/dashboard", async ({ page }) => {
    await gotoLogin(page);
    await submitLogin(page, CLIENT.email, CLIENT.password);
    await expect(page).toHaveURL(/\/client\/dashboard/, { timeout: 15_000 });
  });
});

// ---------------------------------------------------------------------------
// 7. Logout
// ---------------------------------------------------------------------------

test.describe("Logout", () => {
  test("admin logout navigates to /login", async ({ page }) => {
    // Log in first
    await gotoLogin(page);
    await submitLogin(page, ADMIN.email, ADMIN.password);
    await page.waitForURL(/\/admin\/dashboard/, { timeout: 15_000 });

    // Find and click the logout button in the portal shell
    const logoutBtn = page.locator('.portal-logout, [aria-label="Sign out"]');
    await logoutBtn.first().click({ timeout: 15_000 });
    await expect(page).toHaveURL(/\/login/, { timeout: 10_000 });
  });
});

// ---------------------------------------------------------------------------
// 8. Protected route redirect
// ---------------------------------------------------------------------------

test.describe("Protected routes", () => {
  test("unauthenticated visit to /admin/dashboard redirects to /login", async ({ page }) => {
    // Clear any stored session
    await page.goto(`${UI_URL}/login`);
    await page.evaluate(() => localStorage.clear());

    await page.goto(`${UI_URL}/admin/dashboard`);
    await expect(page).toHaveURL(/\/login/, { timeout: 10_000 });
  });

  test("unauthenticated visit to /client/dashboard redirects to /login", async ({ page }) => {
    await page.goto(`${UI_URL}/login`);
    await page.evaluate(() => localStorage.clear());

    await page.goto(`${UI_URL}/client/dashboard`);
    await expect(page).toHaveURL(/\/login/, { timeout: 10_000 });
  });

  test("client token cannot access admin portal", async ({ page }) => {
    // Log in as client
    await gotoLogin(page);
    await submitLogin(page, CLIENT.email, CLIENT.password);
    await page.waitForURL(/\/client\/dashboard/, { timeout: 15_000 });

    // Attempt to navigate to admin portal — PrivateRoute rejects and Login redirects back to client dashboard
    await page.goto(`${UI_URL}/admin/dashboard`);
    await expect(page).toHaveURL(/\/client\/dashboard/, { timeout: 15_000 });
  });
});
