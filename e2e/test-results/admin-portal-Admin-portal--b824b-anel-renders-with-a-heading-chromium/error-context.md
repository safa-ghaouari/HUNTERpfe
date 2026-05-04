# Instructions

- Following Playwright test failed.
- Explain why, be concise, respect Playwright best practices.
- Provide a snippet of code with the fix, if possible.

# Test info

- Name: admin-portal.spec.js >> Admin portal — Sources >> Sources panel renders with a heading
- Location: tests/admin-portal.spec.js:148:3

# Error details

```
Error: expect(locator).toBeVisible() failed

Locator: locator('.portal-page-header h1, .portal-page-header')
Expected: visible
Error: strict mode violation: locator('.portal-page-header h1, .portal-page-header') resolved to 2 elements:
    1) <div class="portal-page-header">…</div> aka locator('div').filter({ hasText: 'AdminSourcesThreat' }).nth(4)
    2) <h1>Sources</h1> aka getByRole('heading', { name: 'Sources', exact: true })

Call log:
  - Expect "toBeVisible" with timeout 10000ms
  - waiting for locator('.portal-page-header h1, .portal-page-header')

```

# Page snapshot

```yaml
- generic [ref=e2]:
  - generic [ref=e3]:
    - complementary [ref=e4]:
      - generic [ref=e5]:
        - generic [ref=e6]: H
        - generic [ref=e7]:
          - generic [ref=e8]: HUNTER
          - generic [ref=e9]: Threat Intelligence Operations
      - generic [ref=e10]: SOC Admin
      - navigation [ref=e11]:
        - generic [ref=e12]:
          - generic [ref=e13]: Main
          - button "Overview" [ref=e14] [cursor=pointer]:
            - img [ref=e16]
            - generic [ref=e18]: Overview
          - button "Launch Center" [ref=e19] [cursor=pointer]:
            - img [ref=e21]
            - generic [ref=e23]: Launch Center
        - generic [ref=e24]:
          - generic [ref=e25]: Operations
          - button "Clients" [ref=e26] [cursor=pointer]:
            - img [ref=e28]
            - generic [ref=e33]: Clients
          - button "Sources" [active] [ref=e34] [cursor=pointer]:
            - img [ref=e36]
            - generic [ref=e38]: Sources
          - button "Collections" [ref=e39] [cursor=pointer]:
            - img [ref=e41]
            - generic [ref=e43]: Collections
        - generic [ref=e44]:
          - generic [ref=e45]: integrations
          - button "Secureworks XDR" [ref=e46] [cursor=pointer]:
            - img [ref=e48]
            - generic [ref=e50]: Secureworks XDR
          - button "OpenVAS" [ref=e51] [cursor=pointer]:
            - img [ref=e53]
            - generic [ref=e55]: OpenVAS
          - button "Source Health" [ref=e56] [cursor=pointer]:
            - img [ref=e58]
            - generic [ref=e59]: Source Health
        - generic [ref=e60]:
          - generic [ref=e61]: Intelligence
          - button "Hunting Jobs" [ref=e62] [cursor=pointer]:
            - img [ref=e64]
            - generic [ref=e66]: Hunting Jobs
          - button "IoC Center" [ref=e67] [cursor=pointer]:
            - img [ref=e69]
            - generic [ref=e71]: IoC Center
          - button "Correlation" [ref=e72] [cursor=pointer]:
            - img [ref=e74]
            - generic [ref=e76]: Correlation
          - button "Alerts" [ref=e77] [cursor=pointer]:
            - img [ref=e79]
            - generic [ref=e82]: Alerts
          - button "Reports" [ref=e83] [cursor=pointer]:
            - img [ref=e85]
            - generic [ref=e88]: Reports
        - generic [ref=e89]:
          - generic [ref=e90]: response
          - button "Redirection" [ref=e91] [cursor=pointer]:
            - img [ref=e93]
            - generic [ref=e96]: Redirection
        - generic [ref=e97]:
          - generic [ref=e98]: System
          - button "Audit Logs" [ref=e99] [cursor=pointer]:
            - img [ref=e101]
            - generic [ref=e102]: Audit Logs
          - button "Platform" [ref=e103] [cursor=pointer]:
            - img [ref=e105]
            - generic [ref=e106]: Platform
      - generic [ref=e107]:
        - button "Light mode" [ref=e108] [cursor=pointer]:
          - generic [ref=e109]:
            - img [ref=e110]
            - generic [ref=e116]: Light mode
        - generic [ref=e118]:
          - generic [ref=e119]: SA
          - generic [ref=e120]:
            - generic [ref=e121]: Soc Admin
            - generic [ref=e122]: soc.admin@example.local
          - button "Sign out" [ref=e123] [cursor=pointer]:
            - img [ref=e124]
    - main [ref=e127]:
      - generic [ref=e128]:
        - generic [ref=e129]:
          - generic [ref=e130]: SOC Admin
          - generic [ref=e131]: /
          - generic [ref=e132]: Sources
        - generic [ref=e133]:
          - generic [ref=e137]: Status
          - generic [ref=e138]:
            - img [ref=e140]
            - textbox [ref=e143]:
              - /placeholder: Search...
          - button "Notifications" [ref=e144] [cursor=pointer]:
            - img [ref=e145]
      - generic [ref=e150]:
        - generic [ref=e152]:
          - generic [ref=e153]: Admin
          - heading "Sources" [level=1] [ref=e154]
          - paragraph [ref=e155]: Threat intelligence feeds and collectors.
        - generic [ref=e156]:
          - generic [ref=e157]:
            - heading "0 sources" [level=2] [ref=e159]
            - generic [ref=e161]:
              - generic [ref=e162]:
                - generic:
                  - img
                - textbox "Search sources…" [ref=e163]
              - button "+ Add source" [ref=e164] [cursor=pointer]
          - generic [ref=e168]: Loading...
  - button "Tweaks" [ref=e169] [cursor=pointer]
```

# Test source

```ts
  49  | 
  50  |   test("sidebar renders the HUNTER brand", async ({ page }) => {
  51  |     await expect(page.locator(".portal-brand__title")).toHaveText("HUNTER");
  52  |   });
  53  | 
  54  |   test("sidebar shows the admin role badge", async ({ page }) => {
  55  |     const badge = page.locator(".portal-role-badge");
  56  |     await expect(badge).toBeVisible();
  57  |     await expect(badge).toContainText(/admin/i);
  58  |   });
  59  | 
  60  |   test("Overview nav item is active on /admin/dashboard", async ({ page }) => {
  61  |     const activeItem = page.locator(".portal-nav__item.is-active");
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
> 149 |     await expect(page.locator(".portal-page-header h1, .portal-page-header")).toBeVisible({ timeout: 10_000 });
      |                                                                               ^ Error: expect(locator).toBeVisible() failed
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
  162 |   test.beforeEach(async ({ page }) => {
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