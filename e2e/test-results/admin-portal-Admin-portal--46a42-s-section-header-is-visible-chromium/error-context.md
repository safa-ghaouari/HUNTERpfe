# Instructions

- Following Playwright test failed.
- Explain why, be concise, respect Playwright best practices.
- Provide a snippet of code with the fix, if possible.

# Test info

- Name: admin-portal.spec.js >> Admin portal — Alerts >> Alerts section header is visible
- Location: tests/admin-portal.spec.js:172:3

# Error details

```
Test timeout of 60000ms exceeded while running "beforeEach" hook.
```

# Test source

```ts
  62  |     await expect(activeItem).toBeVisible();
  63  |     await expect(activeItem.locator(".portal-nav__label")).toContainText(/Overview/i);
  64  |   });
  65  | 
  66  |   test("logout button is present in sidebar footer", async ({ page }) => {
  67  |     await expect(page.locator(".portal-logout")).toBeVisible();
  68  |   });
  69  | 
  70  |   test("theme toggle button is present", async ({ page }) => {
  71  |     await expect(page.locator(".portal-theme-toggle")).toBeVisible();
  72  |   });
  73  | 
  74  |   test("topbar breadcrumb shows HUNTER and current section", async ({ page }) => {
  75  |     await expect(page.locator(".topbar-breadcrumb")).toBeVisible();
  76  |     await expect(page.locator(".topbar-breadcrumb")).toContainText("HUNTER");
  77  |   });
  78  | });
  79  | 
  80  | // ---------------------------------------------------------------------------
  81  | // 2. Sidebar navigation — each section renders without error
  82  | // ---------------------------------------------------------------------------
  83  | 
  84  | test.describe("Admin portal — section navigation", () => {
  85  |   test.beforeEach(async ({ page }) => {
  86  |     await loginAsAdmin(page);
  87  |   });
  88  | 
  89  |   // Map: nav label → expected URL fragment
  90  |   const SECTIONS = [
  91  |     { label: "Overview",       url: "dashboard" },
  92  |     { label: "Launch Center",  url: "launch" },
  93  |     { label: "Clients",        url: "clients" },
  94  |     { label: "Sources",        url: "sources" },
  95  |     { label: "Collections",    url: "collections" },
  96  |     { label: "Hunting Jobs",   url: "jobs" },
  97  |     { label: "IoC Center",     url: "iocs" },
  98  |     { label: "Alerts",         url: "alerts" },
  99  |     { label: "Reports",        url: "reports" },
  100 |     { label: "Platform",       url: "platform" },
  101 |   ];
  102 | 
  103 |   for (const { label, url } of SECTIONS) {
  104 |     test(`clicking "${label}" navigates to /admin/${url}`, async ({ page }) => {
  105 |       const navItem = page.locator(`.portal-nav__item:has-text("${label}")`).first();
  106 |       await navItem.click();
  107 |       await expect(page).toHaveURL(new RegExp(`/admin/${url}`), { timeout: 15_000 });
  108 | 
  109 |       // The clicked item should be active
  110 |       await expect(navItem).toHaveClass(/is-active/);
  111 | 
  112 |       // The main content area should be visible and not show a crash
  113 |       await expect(page.locator(".portal-main")).toBeVisible();
  114 |     });
  115 |   }
  116 | });
  117 | 
  118 | // ---------------------------------------------------------------------------
  119 | // 3. Dashboard stat cards
  120 | // ---------------------------------------------------------------------------
  121 | 
  122 | test.describe("Admin portal — dashboard", () => {
  123 |   test.beforeEach(async ({ page }) => {
  124 |     await loginAsAdmin(page);
  125 |   });
  126 | 
  127 |   test("dashboard renders the portal-page-grid container", async ({ page }) => {
  128 |     await expect(page.locator(".portal-page-grid")).toBeVisible({ timeout: 15_000 });
  129 |   });
  130 | 
  131 |   test("dashboard renders at least one stat card or panel", async ({ page }) => {
  132 |     const hasStatCard = await page.locator(".stat-card, .portal-stat-card, .panel").first().isVisible({ timeout: 10_000 }).catch(() => false);
  133 |     expect(hasStatCard).toBe(true);
  134 |   });
  135 | });
  136 | 
  137 | // ---------------------------------------------------------------------------
  138 | // 4. Sources section
  139 | // ---------------------------------------------------------------------------
  140 | 
  141 | test.describe("Admin portal — Sources", () => {
  142 |   test.beforeEach(async ({ page }) => {
  143 |     await loginAsAdmin(page);
  144 |     await page.click('.portal-nav__item:has-text("Sources")');
  145 |     await page.waitForURL(/\/admin\/sources/, { timeout: 15_000 });
  146 |   });
  147 | 
  148 |   test("Sources panel renders with a heading", async ({ page }) => {
  149 |     await expect(page.locator(".portal-page-header h1, .portal-page-header")).toBeVisible({ timeout: 10_000 });
  150 |   });
  151 | 
  152 |   test("Sources panel has an '+ Add source' button", async ({ page }) => {
  153 |     await expect(page.locator("button:has-text('Add source')")).toBeVisible({ timeout: 10_000 });
  154 |   });
  155 | });
  156 | 
  157 | // ---------------------------------------------------------------------------
  158 | // 5. Alerts section
  159 | // ---------------------------------------------------------------------------
  160 | 
  161 | test.describe("Admin portal — Alerts", () => {
> 162 |   test.beforeEach(async ({ page }) => {
      |        ^ Test timeout of 60000ms exceeded while running "beforeEach" hook.
  163 |     await loginAsAdmin(page);
  164 |     await page.click('.portal-nav__item:has-text("Alerts")');
  165 |     await page.waitForURL(/\/admin\/alerts/, { timeout: 15_000 });
  166 |   });
  167 | 
  168 |   test("Alerts section renders a panel", async ({ page }) => {
  169 |     await expect(page.locator(".panel, .portal-page-grid")).toBeVisible({ timeout: 10_000 });
  170 |   });
  171 | 
  172 |   test("Alerts section header is visible", async ({ page }) => {
  173 |     await expect(page.locator(".portal-page-header")).toBeVisible({ timeout: 10_000 });
  174 |   });
  175 | });
  176 | 
  177 | // ---------------------------------------------------------------------------
  178 | // 6. Reports section
  179 | // ---------------------------------------------------------------------------
  180 | 
  181 | test.describe("Admin portal — Reports", () => {
  182 |   test.beforeEach(async ({ page }) => {
  183 |     await loginAsAdmin(page);
  184 |     await page.click('.portal-nav__item:has-text("Reports")');
  185 |     await page.waitForURL(/\/admin\/reports/, { timeout: 15_000 });
  186 |   });
  187 | 
  188 |   test("Reports section renders without error", async ({ page }) => {
  189 |     await expect(page.locator(".portal-main")).toBeVisible();
  190 |     const errorOverlay = await page.locator(".error-overlay, [data-testid='error']").count();
  191 |     expect(errorOverlay).toBe(0);
  192 |   });
  193 | });
  194 | 
  195 | // ---------------------------------------------------------------------------
  196 | // 7. RBAC — client cannot access admin portal
  197 | // ---------------------------------------------------------------------------
  198 | 
  199 | test.describe("Admin portal — RBAC", () => {
  200 |   test("client user is bounced away from /admin/dashboard", async ({ page }) => {
  201 |     await loginAsClient(page);
  202 | 
  203 |     // Direct navigation attempt to admin area — PrivateRoute rejects, Login redirects back to client portal
  204 |     await page.goto(`${UI_URL}/admin/dashboard`);
  205 |     await expect(page).toHaveURL(/\/client\/dashboard/, { timeout: 15_000 });
  206 |   });
  207 | 
  208 |   test("client user is bounced away from /admin/sources", async ({ page }) => {
  209 |     await loginAsClient(page);
  210 |     await page.goto(`${UI_URL}/admin/sources`);
  211 |     await expect(page).toHaveURL(/\/client\/dashboard/, { timeout: 15_000 });
  212 |   });
  213 | });
  214 | 
  215 | // ---------------------------------------------------------------------------
  216 | // 8. Logout from admin portal
  217 | // ---------------------------------------------------------------------------
  218 | 
  219 | test.describe("Admin portal — logout", () => {
  220 |   test("clicking the logout button redirects to /login", async ({ page }) => {
  221 |     await loginAsAdmin(page);
  222 |     await page.click(".portal-logout", { timeout: 10_000 });
  223 |     await expect(page).toHaveURL(/\/login/, { timeout: 15_000 });
  224 |   });
  225 | 
  226 |   test("after logout, the admin portal is no longer accessible", async ({ page }) => {
  227 |     await loginAsAdmin(page);
  228 |     await page.click(".portal-logout");
  229 |     await page.waitForURL(/\/login/);
  230 | 
  231 |     await page.goto(`${UI_URL}/admin/dashboard`);
  232 |     await expect(page).toHaveURL(/\/login/, { timeout: 10_000 });
  233 |   });
  234 | });
  235 | 
```