# Instructions

- Following Playwright test failed.
- Explain why, be concise, respect Playwright best practices.
- Provide a snippet of code with the fix, if possible.

# Test info

- Name: client-portal.spec.js >> Client portal — Alerts >> Alerts section contains a table or empty state
- Location: tests/client-portal.spec.js:145:3

# Error details

```
Test timeout of 60000ms exceeded while running "beforeEach" hook.
```

# Test source

```ts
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
  128 | // ---------------------------------------------------------------------------
  129 | // 4. Alerts section
  130 | // ---------------------------------------------------------------------------
  131 | 
  132 | test.describe("Client portal — Alerts", () => {
> 133 |   test.beforeEach(async ({ page }) => {
      |        ^ Test timeout of 60000ms exceeded while running "beforeEach" hook.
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
  180 |     await page.click('.portal-nav__item:has-text("Threat Intel")');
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
```