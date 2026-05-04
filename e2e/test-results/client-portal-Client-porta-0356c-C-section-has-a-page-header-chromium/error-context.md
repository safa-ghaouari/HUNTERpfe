# Instructions

- Following Playwright test failed.
- Explain why, be concise, respect Playwright best practices.
- Provide a snippet of code with the fix, if possible.

# Test info

- Name: client-portal.spec.js >> Client portal — Threat Intel >> IoC section has a page header
- Location: tests/client-portal.spec.js:188:3

# Error details

```
Test timeout of 60000ms exceeded while running "beforeEach" hook.
```

```
Error: page.click: Test timeout of 60000ms exceeded.
Call log:
  - waiting for locator('.portal-nav__item:has-text("Threat Intel")')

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
      - generic [ref=e10]: Client Portal
      - navigation [ref=e11]:
        - generic [ref=e12]:
          - generic [ref=e13]: Main
          - button "Overview" [ref=e14] [cursor=pointer]:
            - img [ref=e16]
            - generic [ref=e18]: Overview
          - button "My Alerts" [ref=e19] [cursor=pointer]:
            - img [ref=e21]
            - generic [ref=e24]: My Alerts
          - button "Reports" [ref=e25] [cursor=pointer]:
            - img [ref=e27]
            - generic [ref=e30]: Reports
      - generic [ref=e31]:
        - button "Light mode" [ref=e32] [cursor=pointer]:
          - generic [ref=e33]:
            - img [ref=e34]
            - generic [ref=e40]: Light mode
        - generic [ref=e42]:
          - generic [ref=e43]: CL
          - generic [ref=e44]:
            - generic [ref=e45]: Client
            - generic [ref=e46]: client@hunter.local
          - button "Sign out" [ref=e47] [cursor=pointer]:
            - img [ref=e48]
    - main [ref=e51]:
      - generic [ref=e52]:
        - generic [ref=e53]:
          - generic [ref=e54]: Client Workspace
          - generic [ref=e55]: /
          - generic [ref=e56]: Overview
        - generic [ref=e57]:
          - generic [ref=e58]:
            - generic [ref=e61]: API
            - generic [ref=e64]: DB
            - generic [ref=e67]: Elastic
            - generic [ref=e70]: Monitor
            - generic [ref=e73]: Grafana
            - generic [ref=e76]: Cases
          - generic [ref=e77]:
            - img [ref=e79]
            - textbox [ref=e82]:
              - /placeholder: Search...
          - button "Notifications" [ref=e83] [cursor=pointer]:
            - img [ref=e84]
      - generic [ref=e89]:
        - generic [ref=e91]:
          - generic [ref=e92]: Client Portal
          - heading "Security Overview" [level=1] [ref=e93]
          - paragraph [ref=e94]: Your threat intelligence and incident dashboard.
        - generic [ref=e95]:
          - generic [ref=e96]:
            - generic [ref=e97]: Open Alerts
            - generic [ref=e98]: "0"
            - generic [ref=e99]: 0 critical
          - generic [ref=e100]:
            - generic [ref=e101]: Total Alerts
            - generic [ref=e102]: "0"
            - generic [ref=e103]: All severity levels
          - generic [ref=e104]:
            - generic [ref=e105]: Reports Ready
            - generic [ref=e106]: "0"
            - generic [ref=e107]: 0 total
          - generic [ref=e108]:
            - generic [ref=e109]: Investigating
            - generic [ref=e110]: "0"
            - generic [ref=e111]: Active cases
        - generic [ref=e112]:
          - generic [ref=e113]:
            - generic [ref=e114]:
              - generic [ref=e115]:
                - heading "Recent Alerts" [level=2] [ref=e116]
                - paragraph [ref=e117]: Detections in your environment
              - button "View all" [ref=e119] [cursor=pointer]
            - generic [ref=e121]:
              - generic [ref=e122]: "0"
              - generic [ref=e123]: No alerts.
          - generic [ref=e124]:
            - generic [ref=e125]:
              - generic [ref=e126]:
                - heading "Reports" [level=2] [ref=e127]
                - paragraph [ref=e128]: Generated threat intelligence reports
              - button "View all" [ref=e130] [cursor=pointer]
            - generic [ref=e132]:
              - generic [ref=e133]: "0"
              - generic [ref=e134]: No reports yet.
  - button "Tweaks" [ref=e135] [cursor=pointer]
```

# Test source

```ts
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
  128 | // ---------------------------------------------------------------------------
  129 | // 4. Alerts section
  130 | // ---------------------------------------------------------------------------
  131 | 
  132 | test.describe("Client portal — Alerts", () => {
  133 |   test.beforeEach(async ({ page }) => {
  134 |     await loginAsClient(page);
  135 |     await page.click('.portal-nav__item:has-text("My Alerts")');
  136 |     await page.waitForURL(/\/client\/alerts/, { timeout: 15_000 });
  137 |   });
  138 | 
  139 |   test("Alerts section renders a panel or page header", async ({ page }) => {
  140 |     await expect(
  141 |       page.locator(".panel, .portal-page-header, .portal-page-grid")
  142 |     ).toBeVisible({ timeout: 10_000 });
  143 |   });
  144 | 
  145 |   test("Alerts section contains a table or empty state", async ({ page }) => {
  146 |     const el = page.locator(".data-table, .empty-state, table, .portal-empty-state");
  147 |     await expect(el.first()).toBeVisible({ timeout: 10_000 });
  148 |   });
  149 | });
  150 | 
  151 | // ---------------------------------------------------------------------------
  152 | // 5. Reports section
  153 | // ---------------------------------------------------------------------------
  154 | 
  155 | test.describe("Client portal — Reports", () => {
  156 |   test.beforeEach(async ({ page }) => {
  157 |     await loginAsClient(page);
  158 |     await page.click('.portal-nav__item:has-text("Reports")');
  159 |     await page.waitForURL(/\/client\/reports/, { timeout: 15_000 });
  160 |   });
  161 | 
  162 |   test("Reports section renders without error", async ({ page }) => {
  163 |     await expect(page.locator(".portal-main")).toBeVisible();
  164 |     const errorOverlays = await page.locator(".error-overlay, [data-testid='error']").count();
  165 |     expect(errorOverlays).toBe(0);
  166 |   });
  167 | 
  168 |   test("Reports page header is visible", async ({ page }) => {
  169 |     await expect(page.locator(".portal-page-header")).toBeVisible({ timeout: 10_000 });
  170 |   });
  171 | });
  172 | 
  173 | // ---------------------------------------------------------------------------
  174 | // 6. Threat Intel (IoCs) section
  175 | // ---------------------------------------------------------------------------
  176 | 
  177 | test.describe("Client portal — Threat Intel", () => {
  178 |   test.beforeEach(async ({ page }) => {
  179 |     await loginAsClient(page);
> 180 |     await page.click('.portal-nav__item:has-text("Threat Intel")');
      |                ^ Error: page.click: Test timeout of 60000ms exceeded.
  181 |     await page.waitForURL(/\/client\/iocs/, { timeout: 15_000 });
  182 |   });
  183 | 
  184 |   test("IoC section renders without error", async ({ page }) => {
  185 |     await expect(page.locator(".portal-main")).toBeVisible();
  186 |   });
  187 | 
  188 |   test("IoC section has a page header", async ({ page }) => {
  189 |     await expect(page.locator(".portal-page-header")).toBeVisible({ timeout: 10_000 });
  190 |   });
  191 | });
  192 | 
  193 | // ---------------------------------------------------------------------------
  194 | // 7. Assets section
  195 | // ---------------------------------------------------------------------------
  196 | 
  197 | test.describe("Client portal — Assets", () => {
  198 |   test.beforeEach(async ({ page }) => {
  199 |     await loginAsClient(page);
  200 |     await page.click('.portal-nav__item:has-text("Assets")');
  201 |     await page.waitForURL(/\/client\/assets/, { timeout: 15_000 });
  202 |   });
  203 | 
  204 |   test("Assets section renders without error", async ({ page }) => {
  205 |     await expect(page.locator(".portal-main")).toBeVisible();
  206 |   });
  207 | 
  208 |   test("Assets section page header is visible", async ({ page }) => {
  209 |     await expect(page.locator(".portal-page-header")).toBeVisible({ timeout: 10_000 });
  210 |   });
  211 | });
  212 | 
  213 | // ---------------------------------------------------------------------------
  214 | // 8. Notifications section
  215 | // ---------------------------------------------------------------------------
  216 | 
  217 | test.describe("Client portal — Notifications", () => {
  218 |   test.beforeEach(async ({ page }) => {
  219 |     await loginAsClient(page);
  220 |     await page.click('.portal-nav__item:has-text("Notifications")');
  221 |     await page.waitForURL(/\/client\/notifications/, { timeout: 15_000 });
  222 |   });
  223 | 
  224 |   test("Notifications section renders without error", async ({ page }) => {
  225 |     await expect(page.locator(".portal-main")).toBeVisible();
  226 |   });
  227 | 
  228 |   test("Notifications panel or empty state is visible", async ({ page }) => {
  229 |     const el = page.locator(".panel, .empty-state, .portal-empty-state, .notification-list");
  230 |     await expect(el.first()).toBeVisible({ timeout: 10_000 });
  231 |   });
  232 | });
  233 | 
  234 | // ---------------------------------------------------------------------------
  235 | // 9. RBAC — admin cannot access client portal sections
  236 | // ---------------------------------------------------------------------------
  237 | 
  238 | test.describe("Client portal — RBAC", () => {
  239 |   test("admin user is bounced away from /client/dashboard", async ({ page }) => {
  240 |     await loginAsAdmin(page);
  241 |     await page.goto(`${UI_URL}/client/dashboard`);
  242 |     // PrivateRoute rejects, Login redirects admin back to admin portal
  243 |     await expect(page).toHaveURL(/\/admin\/dashboard/, { timeout: 15_000 });
  244 |   });
  245 | 
  246 |   test("admin user is bounced away from /client/alerts", async ({ page }) => {
  247 |     await loginAsAdmin(page);
  248 |     await page.goto(`${UI_URL}/client/alerts`);
  249 |     await expect(page).toHaveURL(/\/admin\/dashboard/, { timeout: 15_000 });
  250 |   });
  251 | 
  252 |   test("unauthenticated user is redirected to /login when accessing /client/reports", async ({ page }) => {
  253 |     await page.goto(`${UI_URL}/login`);
  254 |     await page.evaluate(() => localStorage.clear());
  255 |     await page.goto(`${UI_URL}/client/reports`);
  256 |     await expect(page).toHaveURL(/\/login/, { timeout: 10_000 });
  257 |   });
  258 | });
  259 | 
  260 | // ---------------------------------------------------------------------------
  261 | // 10. Logout from client portal
  262 | // ---------------------------------------------------------------------------
  263 | 
  264 | test.describe("Client portal — logout", () => {
  265 |   test("clicking the logout button redirects to /login", async ({ page }) => {
  266 |     await loginAsClient(page);
  267 |     await page.click(".portal-logout", { timeout: 10_000 });
  268 |     await expect(page).toHaveURL(/\/login/, { timeout: 15_000 });
  269 |   });
  270 | 
  271 |   test("after logout, the client portal is no longer accessible", async ({ page }) => {
  272 |     await loginAsClient(page);
  273 |     await page.click(".portal-logout");
  274 |     await page.waitForURL(/\/login/);
  275 | 
  276 |     await page.goto(`${UI_URL}/client/dashboard`);
  277 |     await expect(page).toHaveURL(/\/login/, { timeout: 10_000 });
  278 |   });
  279 | });
  280 | 
```