# Instructions

- Following Playwright test failed.
- Explain why, be concise, respect Playwright best practices.
- Provide a snippet of code with the fix, if possible.

# Test info

- Name: client-portal.spec.js >> Client portal — Assets >> Assets section renders without error
- Location: tests/client-portal.spec.js:204:3

# Error details

```
TimeoutError: page.waitForURL: Timeout 30000ms exceeded.
=========================== logs ===========================
waiting for navigation until "load"
============================================================
```

# Page snapshot

```yaml
- generic [ref=e3]:
  - generic [ref=e5]:
    - generic [ref=e6]: H
    - generic [ref=e7]: Threat Intelligence Operations
    - heading "HUNTER" [level=1] [ref=e8]
    - paragraph [ref=e9]: Multi-tenant threat intelligence workspace for collection, hunting, correlation, alerting, and executive reporting.
    - generic [ref=e10]:
      - generic [ref=e11]:
        - generic [ref=e12]: 24/7
        - generic [ref=e13]: SOC coverage
      - generic [ref=e14]:
        - generic [ref=e15]: RBAC
        - generic [ref=e16]: Scoped access
      - generic [ref=e17]:
        - generic [ref=e18]: Live
        - generic [ref=e19]: Hunt operations
    - generic [ref=e20]: Threat Intelligence Operations Platform
  - generic [ref=e22]:
    - generic [ref=e23]: Secure Access
    - heading "Sign in" [level=2] [ref=e24]
    - paragraph [ref=e25]: Use your real HUNTER account. Authentication is wired to the live backend.
    - generic [ref=e26]:
      - generic [ref=e27]:
        - generic [ref=e28]: Email address
        - textbox "Email address" [ref=e29]:
          - /placeholder: you@company.com
          - text: client@hunter.local
      - generic [ref=e30]:
        - generic [ref=e31]:
          - generic [ref=e32]: Password
          - button "Managed by SOC" [ref=e33] [cursor=pointer]
        - generic [ref=e34]:
          - textbox "Password" [ref=e35]:
            - /placeholder: Enter your password
            - text: clientpass123
          - button "SHOW" [ref=e36] [cursor=pointer]
      - button "Signing in..." [disabled] [ref=e37]
    - generic [ref=e38]: Protected by RBAC | TLS | audit logging
    - generic "Preview credentials" [ref=e39]:
      - generic [ref=e40]: Preview credentials
      - generic [ref=e41]:
        - button "SOC Admin soc.admin@hunter.local" [ref=e42] [cursor=pointer]:
          - generic [ref=e43]: SOC Admin
          - generic [ref=e44]: soc.admin@hunter.local
        - button "Client client.preview@hunter.local" [ref=e45] [cursor=pointer]:
          - generic [ref=e46]: Client
          - generic [ref=e47]: client.preview@hunter.local
```

# Test source

```ts
  1   | /**
  2   |  * E2E — Client portal browser navigation
  3   |  *
  4   |  * Verifies that an authenticated client user can navigate all sections of the
  5   |  * client portal and that each section renders without errors.  Also confirms
  6   |  * RBAC: the client portal sections must be unreachable by admin users.
  7   |  *
  8   |  * Requires: React frontend + FastAPI backend running.
  9   |  */
  10  | 
  11  | // @ts-check
  12  | const { test, expect } = require("@playwright/test");
  13  | const { ADMIN, CLIENT } = require("./helpers");
  14  | 
  15  | const UI_URL = process.env.HUNTER_UI_URL || "http://localhost:3002";
  16  | 
  17  | // ---------------------------------------------------------------------------
  18  | // Login helpers
  19  | // ---------------------------------------------------------------------------
  20  | 
  21  | async function loginAsClient(page) {
  22  |   await page.goto(`${UI_URL}/login`);
  23  |   await page.waitForSelector('#login-email', { timeout: 30_000 });
  24  |   await page.fill('#login-email', CLIENT.email);
  25  |   await page.fill('#login-password', CLIENT.password);
  26  |   await page.click('button[type="submit"]');
> 27  |   await page.waitForURL(/\/client\/dashboard/, { timeout: 30_000 });
      |              ^ TimeoutError: page.waitForURL: Timeout 30000ms exceeded.
  28  |   // Wait for nav items to be rendered before any test interaction
  29  |   await page.waitForSelector('.portal-nav__item', { timeout: 15_000 });
  30  | }
  31  | 
  32  | async function loginAsAdmin(page) {
  33  |   await page.goto(`${UI_URL}/login`);
  34  |   await page.waitForSelector('#login-email', { timeout: 30_000 });
  35  |   await page.fill('#login-email', ADMIN.email);
  36  |   await page.fill('#login-password', ADMIN.password);
  37  |   await page.click('button[type="submit"]');
  38  |   await page.waitForURL(/\/admin\/dashboard/, { timeout: 30_000 });
  39  | }
  40  | 
  41  | // ---------------------------------------------------------------------------
  42  | // 1. Portal chrome
  43  | // ---------------------------------------------------------------------------
  44  | 
  45  | test.describe("Client portal — chrome", () => {
  46  |   test.beforeEach(async ({ page }) => {
  47  |     await loginAsClient(page);
  48  |   });
  49  | 
  50  |   test("sidebar renders the HUNTER brand", async ({ page }) => {
  51  |     await expect(page.locator(".portal-brand__title")).toHaveText("HUNTER");
  52  |   });
  53  | 
  54  |   test("sidebar shows a client role badge", async ({ page }) => {
  55  |     const badge = page.locator(".portal-role-badge");
  56  |     await expect(badge).toBeVisible();
  57  |     await expect(badge).toContainText(/client/i);
  58  |   });
  59  | 
  60  |   test("Overview nav item is active on /client/dashboard", async ({ page }) => {
  61  |     const activeItem = page.locator(".portal-nav__item.is-active");
  62  |     await expect(activeItem).toBeVisible();
  63  |     await expect(activeItem.locator(".portal-nav__label")).toContainText(/Overview/i);
  64  |   });
  65  | 
  66  |   test("logout button is present in sidebar footer", async ({ page }) => {
  67  |     await expect(page.locator(".portal-logout")).toBeVisible();
  68  |   });
  69  | 
  70  |   test("user email is shown in the user card", async ({ page }) => {
  71  |     const userCard = page.locator(".portal-user-card");
  72  |     await expect(userCard).toBeVisible();
  73  |     await expect(userCard).toContainText(CLIENT.email);
  74  |   });
  75  | });
  76  | 
  77  | // ---------------------------------------------------------------------------
  78  | // 2. Sidebar navigation — each section renders without error
  79  | // ---------------------------------------------------------------------------
  80  | 
  81  | test.describe("Client portal — section navigation", () => {
  82  |   test.beforeEach(async ({ page }) => {
  83  |     await loginAsClient(page);
  84  |   });
  85  | 
  86  |   const SECTIONS = [
  87  |     { label: "Overview",      url: "dashboard" },
  88  |     { label: "My Alerts",     url: "alerts" },
  89  |     { label: "Reports",       url: "reports" },
  90  |     { label: "Threat Intel",  url: "iocs" },
  91  |     { label: "Assets",        url: "assets" },
  92  |     { label: "Notifications", url: "notifications" },
  93  |   ];
  94  | 
  95  |   for (const { label, url } of SECTIONS) {
  96  |     test(`clicking "${label}" navigates to /client/${url}`, async ({ page }) => {
  97  |       const navItem = page.locator(`.portal-nav__item:has-text("${label}")`).first();
  98  |       await navItem.click();
  99  |       await expect(page).toHaveURL(new RegExp(`/client/${url}`), { timeout: 15_000 });
  100 | 
  101 |       // Clicked item should be active
  102 |       await expect(navItem).toHaveClass(/is-active/);
  103 | 
  104 |       // Main content area should render
  105 |       await expect(page.locator(".portal-main")).toBeVisible();
  106 |     });
  107 |   }
  108 | });
  109 | 
  110 | // ---------------------------------------------------------------------------
  111 | // 3. Client dashboard overview
  112 | // ---------------------------------------------------------------------------
  113 | 
  114 | test.describe("Client portal — dashboard", () => {
  115 |   test.beforeEach(async ({ page }) => {
  116 |     await loginAsClient(page);
  117 |   });
  118 | 
  119 |   test("dashboard renders the portal-page-grid container", async ({ page }) => {
  120 |     await expect(page.locator(".portal-page-grid")).toBeVisible({ timeout: 15_000 });
  121 |   });
  122 | 
  123 |   test("dashboard page header shows 'Security Overview'", async ({ page }) => {
  124 |     await expect(page.locator(".portal-page-header h1")).toContainText(/Security Overview|Overview/i, { timeout: 15_000 });
  125 |   });
  126 | });
  127 | 
```