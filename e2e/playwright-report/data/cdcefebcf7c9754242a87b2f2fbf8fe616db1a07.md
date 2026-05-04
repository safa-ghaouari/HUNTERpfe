# Instructions

- Following Playwright test failed.
- Explain why, be concise, respect Playwright best practices.
- Provide a snippet of code with the fix, if possible.

# Test info

- Name: admin-portal.spec.js >> Admin portal — Sources >> Sources panel renders with a heading
- Location: tests/admin-portal.spec.js:155:3

# Error details

```
Error: expect(locator).toBeVisible() failed

Locator: locator('.portal-page-header__title')
Expected: visible
Timeout: 10000ms
Error: element(s) not found

Call log:
  - Expect "toBeVisible" with timeout 10000ms
  - waiting for locator('.portal-page-header__title')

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
          - button "Alerts 36" [ref=e77] [cursor=pointer]:
            - img [ref=e79]
            - generic [ref=e82]: Alerts
            - generic [ref=e83]: "36"
          - button "Reports" [ref=e84] [cursor=pointer]:
            - img [ref=e86]
            - generic [ref=e89]: Reports
        - generic [ref=e90]:
          - generic [ref=e91]: response
          - button "Redirection" [ref=e92] [cursor=pointer]:
            - img [ref=e94]
            - generic [ref=e97]: Redirection
        - generic [ref=e98]:
          - generic [ref=e99]: System
          - button "Audit Logs" [ref=e100] [cursor=pointer]:
            - img [ref=e102]
            - generic [ref=e103]: Audit Logs
          - button "Platform" [ref=e104] [cursor=pointer]:
            - img [ref=e106]
            - generic [ref=e107]: Platform
      - generic [ref=e108]:
        - button "Light mode" [ref=e109] [cursor=pointer]:
          - generic [ref=e110]:
            - img [ref=e111]
            - generic [ref=e117]: Light mode
        - generic [ref=e119]:
          - generic [ref=e120]: SA
          - generic [ref=e121]:
            - generic [ref=e122]: Soc Admin
            - generic [ref=e123]: soc.admin@example.local
          - button "Sign out" [ref=e124] [cursor=pointer]:
            - img [ref=e125]
    - main [ref=e128]:
      - generic [ref=e129]:
        - generic [ref=e130]:
          - generic [ref=e131]: SOC Admin
          - generic [ref=e132]: /
          - generic [ref=e133]: Sources
        - generic [ref=e134]:
          - generic [ref=e135]:
            - generic [ref=e138]: API
            - generic [ref=e141]: DB
            - generic [ref=e144]: Elastic
            - generic [ref=e147]: Monitor
            - generic [ref=e150]: Grafana
            - generic [ref=e153]: Cases
          - generic [ref=e154]:
            - img [ref=e156]
            - textbox [ref=e159]:
              - /placeholder: Search...
          - button "Notifications" [ref=e160] [cursor=pointer]:
            - img [ref=e161]
      - generic [ref=e166]:
        - generic [ref=e168]:
          - generic [ref=e169]: Admin
          - heading "Sources" [level=1] [ref=e170]
          - paragraph [ref=e171]: Threat intelligence feeds and collectors.
        - generic [ref=e172]:
          - generic [ref=e173]:
            - heading "21 sources" [level=2] [ref=e175]
            - generic [ref=e177]:
              - generic [ref=e178]:
                - generic:
                  - img
                - textbox "Search sources…" [ref=e179]
              - button "+ Add source" [ref=e180] [cursor=pointer]
          - table [ref=e183]:
            - rowgroup [ref=e184]:
              - row "Name Type Scope Poll (min) Status Last Poll" [ref=e185]:
                - columnheader "Name" [ref=e186]
                - columnheader "Type" [ref=e187]
                - columnheader "Scope" [ref=e188]
                - columnheader "Poll (min)" [ref=e189]
                - columnheader "Status" [ref=e190]
                - columnheader "Last Poll" [ref=e191]
                - columnheader [ref=e192]
            - rowgroup [ref=e193]:
              - row "E2E Test RSS Feed Rss Global 60 Disabled — Open row actions" [ref=e194]:
                - cell "E2E Test RSS Feed" [ref=e195]
                - cell "Rss" [ref=e196]
                - cell "Global" [ref=e197]
                - cell "60" [ref=e198]
                - cell "Disabled" [ref=e199]:
                  - generic [ref=e200]: Disabled
                - cell "—" [ref=e201]
                - cell "Open row actions" [ref=e202]:
                  - button "Open row actions" [ref=e204] [cursor=pointer]: ...
              - row "E2E Test RSS Feed Rss Global 60 Disabled — Open row actions" [ref=e205]:
                - cell "E2E Test RSS Feed" [ref=e206]
                - cell "Rss" [ref=e207]
                - cell "Global" [ref=e208]
                - cell "60" [ref=e209]
                - cell "Disabled" [ref=e210]:
                  - generic [ref=e211]: Disabled
                - cell "—" [ref=e212]
                - cell "Open row actions" [ref=e213]:
                  - button "Open row actions" [ref=e215] [cursor=pointer]: ...
              - row "E2E Test RSS Feed Rss Global 60 Disabled — Open row actions" [ref=e216]:
                - cell "E2E Test RSS Feed" [ref=e217]
                - cell "Rss" [ref=e218]
                - cell "Global" [ref=e219]
                - cell "60" [ref=e220]
                - cell "Disabled" [ref=e221]:
                  - generic [ref=e222]: Disabled
                - cell "—" [ref=e223]
                - cell "Open row actions" [ref=e224]:
                  - button "Open row actions" [ref=e226] [cursor=pointer]: ...
              - row "E2E Test RSS Feed Rss Global 60 Disabled — Open row actions" [ref=e227]:
                - cell "E2E Test RSS Feed" [ref=e228]
                - cell "Rss" [ref=e229]
                - cell "Global" [ref=e230]
                - cell "60" [ref=e231]
                - cell "Disabled" [ref=e232]:
                  - generic [ref=e233]: Disabled
                - cell "—" [ref=e234]
                - cell "Open row actions" [ref=e235]:
                  - button "Open row actions" [ref=e237] [cursor=pointer]: ...
              - row "E2E Test RSS Feed Rss Global 60 Disabled — Open row actions" [ref=e238]:
                - cell "E2E Test RSS Feed" [ref=e239]
                - cell "Rss" [ref=e240]
                - cell "Global" [ref=e241]
                - cell "60" [ref=e242]
                - cell "Disabled" [ref=e243]:
                  - generic [ref=e244]: Disabled
                - cell "—" [ref=e245]
                - cell "Open row actions" [ref=e246]:
                  - button "Open row actions" [ref=e248] [cursor=pointer]: ...
              - row "E2E Test RSS Feed Rss Global 60 Disabled — Open row actions" [ref=e249]:
                - cell "E2E Test RSS Feed" [ref=e250]
                - cell "Rss" [ref=e251]
                - cell "Global" [ref=e252]
                - cell "60" [ref=e253]
                - cell "Disabled" [ref=e254]:
                  - generic [ref=e255]: Disabled
                - cell "—" [ref=e256]
                - cell "Open row actions" [ref=e257]:
                  - button "Open row actions" [ref=e259] [cursor=pointer]: ...
              - row "CIRCL Feed Circl Global 180 Healthy 5/3/2026, 10:20:07 PM Open row actions" [ref=e260]:
                - cell "CIRCL Feed" [ref=e261]
                - cell "Circl" [ref=e262]
                - cell "Global" [ref=e263]
                - cell "180" [ref=e264]
                - cell "Healthy" [ref=e265]:
                  - generic [ref=e266]: Healthy
                - cell "5/3/2026, 10:20:07 PM" [ref=e267]
                - cell "Open row actions" [ref=e268]:
                  - button "Open row actions" [ref=e270] [cursor=pointer]: ...
              - row "CERT-FR RSS Rss Global 60 Healthy 5/3/2026, 10:20:07 PM Open row actions" [ref=e271]:
                - cell "CERT-FR RSS" [ref=e272]
                - cell "Rss" [ref=e273]
                - cell "Global" [ref=e274]
                - cell "60" [ref=e275]
                - cell "Healthy" [ref=e276]:
                  - generic [ref=e277]: Healthy
                - cell "5/3/2026, 10:20:07 PM" [ref=e278]
                - cell "Open row actions" [ref=e279]:
                  - button "Open row actions" [ref=e281] [cursor=pointer]: ...
              - row "AlienVault OTX Subscribed Pulses Otx Global 120 Healthy 5/3/2026, 10:20:07 PM Open row actions" [ref=e282]:
                - cell "AlienVault OTX Subscribed Pulses" [ref=e283]
                - cell "Otx" [ref=e284]
                - cell "Global" [ref=e285]
                - cell "120" [ref=e286]
                - cell "Healthy" [ref=e287]:
                  - generic [ref=e288]: Healthy
                - cell "5/3/2026, 10:20:07 PM" [ref=e289]
                - cell "Open row actions" [ref=e290]:
                  - button "Open row actions" [ref=e292] [cursor=pointer]: ...
              - row "CERT-FR Public MISP Feed Misp Feed Global 180 Healthy 5/3/2026, 10:20:07 PM Open row actions" [ref=e293]:
                - cell "CERT-FR Public MISP Feed" [ref=e294]
                - cell "Misp Feed" [ref=e295]
                - cell "Global" [ref=e296]
                - cell "180" [ref=e297]
                - cell "Healthy" [ref=e298]:
                  - generic [ref=e299]: Healthy
                - cell "5/3/2026, 10:20:07 PM" [ref=e300]
                - cell "Open row actions" [ref=e301]:
                  - button "Open row actions" [ref=e303] [cursor=pointer]: ...
              - row "The Hacker News RSS Rss Global 90 Healthy 5/3/2026, 10:20:07 PM Open row actions" [ref=e304]:
                - cell "The Hacker News RSS" [ref=e305]
                - cell "Rss" [ref=e306]
                - cell "Global" [ref=e307]
                - cell "90" [ref=e308]
                - cell "Healthy" [ref=e309]:
                  - generic [ref=e310]: Healthy
                - cell "5/3/2026, 10:20:07 PM" [ref=e311]
                - cell "Open row actions" [ref=e312]:
                  - button "Open row actions" [ref=e314] [cursor=pointer]: ...
              - row "BleepingComputer RSS Rss Global 90 Healthy 5/3/2026, 10:20:07 PM Open row actions" [ref=e315]:
                - cell "BleepingComputer RSS" [ref=e316]
                - cell "Rss" [ref=e317]
                - cell "Global" [ref=e318]
                - cell "90" [ref=e319]
                - cell "Healthy" [ref=e320]:
                  - generic [ref=e321]: Healthy
                - cell "5/3/2026, 10:20:07 PM" [ref=e322]
                - cell "Open row actions" [ref=e323]:
                  - button "Open row actions" [ref=e325] [cursor=pointer]: ...
              - row "SANS ISC RSS Rss Global 60 Healthy 5/3/2026, 10:20:07 PM Open row actions" [ref=e326]:
                - cell "SANS ISC RSS" [ref=e327]
                - cell "Rss" [ref=e328]
                - cell "Global" [ref=e329]
                - cell "60" [ref=e330]
                - cell "Healthy" [ref=e331]:
                  - generic [ref=e332]: Healthy
                - cell "5/3/2026, 10:20:07 PM" [ref=e333]
                - cell "Open row actions" [ref=e334]:
                  - button "Open row actions" [ref=e336] [cursor=pointer]: ...
              - row "CERT-FR RSS Rss Global 60 Healthy 5/3/2026, 10:20:07 PM Open row actions" [ref=e337]:
                - cell "CERT-FR RSS" [ref=e338]
                - cell "Rss" [ref=e339]
                - cell "Global" [ref=e340]
                - cell "60" [ref=e341]
                - cell "Healthy" [ref=e342]:
                  - generic [ref=e343]: Healthy
                - cell "5/3/2026, 10:20:07 PM" [ref=e344]
                - cell "Open row actions" [ref=e345]:
                  - button "Open row actions" [ref=e347] [cursor=pointer]: ...
              - row "AlienVault OTX Otx Global 120 Healthy 5/3/2026, 10:20:07 PM Open row actions" [ref=e348]:
                - cell "AlienVault OTX" [ref=e349]
                - cell "Otx" [ref=e350]
                - cell "Global" [ref=e351]
                - cell "120" [ref=e352]
                - cell "Healthy" [ref=e353]:
                  - generic [ref=e354]: Healthy
                - cell "5/3/2026, 10:20:07 PM" [ref=e355]
                - cell "Open row actions" [ref=e356]:
                  - button "Open row actions" [ref=e358] [cursor=pointer]: ...
              - row "CIRCL MISP Feed Circl Global 240 Healthy 5/3/2026, 10:20:07 PM Open row actions" [ref=e359]:
                - cell "CIRCL MISP Feed" [ref=e360]
                - cell "Circl" [ref=e361]
                - cell "Global" [ref=e362]
                - cell "240" [ref=e363]
                - cell "Healthy" [ref=e364]:
                  - generic [ref=e365]: Healthy
                - cell "5/3/2026, 10:20:07 PM" [ref=e366]
                - cell "Open row actions" [ref=e367]:
                  - button "Open row actions" [ref=e369] [cursor=pointer]: ...
              - row "CERT-FR Rss Global 60 Healthy 5/3/2026, 10:20:07 PM Open row actions" [ref=e370]:
                - cell "CERT-FR" [ref=e371]
                - cell "Rss" [ref=e372]
                - cell "Global" [ref=e373]
                - cell "60" [ref=e374]
                - cell "Healthy" [ref=e375]:
                  - generic [ref=e376]: Healthy
                - cell "5/3/2026, 10:20:07 PM" [ref=e377]
                - cell "Open row actions" [ref=e378]:
                  - button "Open row actions" [ref=e380] [cursor=pointer]: ...
              - row "The Hacker News Rss Global 60 Healthy 5/3/2026, 10:20:07 PM Open row actions" [ref=e381]:
                - cell "The Hacker News" [ref=e382]
                - cell "Rss" [ref=e383]
                - cell "Global" [ref=e384]
                - cell "60" [ref=e385]
                - cell "Healthy" [ref=e386]:
                  - generic [ref=e387]: Healthy
                - cell "5/3/2026, 10:20:07 PM" [ref=e388]
                - cell "Open row actions" [ref=e389]:
                  - button "Open row actions" [ref=e391] [cursor=pointer]: ...
              - row "Abuse.ch URLhaus Abuse Ch Global 120 Healthy 5/3/2026, 10:20:07 PM Open row actions" [ref=e392]:
                - cell "Abuse.ch URLhaus" [ref=e393]
                - cell "Abuse Ch" [ref=e394]
                - cell "Global" [ref=e395]
                - cell "120" [ref=e396]
                - cell "Healthy" [ref=e397]:
                  - generic [ref=e398]: Healthy
                - cell "5/3/2026, 10:20:07 PM" [ref=e399]
                - cell "Open row actions" [ref=e400]:
                  - button "Open row actions" [ref=e402] [cursor=pointer]: ...
              - row "BleepingComputer Rss Global 60 Healthy 5/3/2026, 10:20:07 PM Open row actions" [ref=e403]:
                - cell "BleepingComputer" [ref=e404]
                - cell "Rss" [ref=e405]
                - cell "Global" [ref=e406]
                - cell "60" [ref=e407]
                - cell "Healthy" [ref=e408]:
                  - generic [ref=e409]: Healthy
                - cell "5/3/2026, 10:20:07 PM" [ref=e410]
                - cell "Open row actions" [ref=e411]:
                  - button "Open row actions" [ref=e413] [cursor=pointer]: ...
              - row "SANS Internet Storm Center Rss Global 60 Healthy 5/3/2026, 10:20:07 PM Open row actions" [ref=e414]:
                - cell "SANS Internet Storm Center" [ref=e415]
                - cell "Rss" [ref=e416]
                - cell "Global" [ref=e417]
                - cell "60" [ref=e418]
                - cell "Healthy" [ref=e419]:
                  - generic [ref=e420]: Healthy
                - cell "5/3/2026, 10:20:07 PM" [ref=e421]
                - cell "Open row actions" [ref=e422]:
                  - button "Open row actions" [ref=e424] [cursor=pointer]: ...
  - button "Tweaks" [ref=e425] [cursor=pointer]
```

# Test source

```ts
  56  |     await expect(page.locator(".portal-brand__title")).toHaveText("HUNTER");
  57  |   });
  58  | 
  59  |   test("sidebar shows the admin role badge", async ({ page }) => {
  60  |     const badge = page.locator(".portal-role-badge");
  61  |     await expect(badge).toBeVisible();
  62  |     // Role badge should indicate admin role
  63  |     await expect(badge).toContainText(/admin/i);
  64  |   });
  65  | 
  66  |   test("Overview nav item is active on /admin/dashboard", async ({ page }) => {
  67  |     const activeItem = page.locator(".portal-nav__item.is-active");
  68  |     await expect(activeItem).toBeVisible();
  69  |     await expect(activeItem.locator(".portal-nav__label")).toContainText(/Overview/i);
  70  |   });
  71  | 
  72  |   test("logout button is present in sidebar footer", async ({ page }) => {
  73  |     await expect(page.locator(".portal-logout")).toBeVisible();
  74  |   });
  75  | 
  76  |   test("theme toggle button is present", async ({ page }) => {
  77  |     await expect(page.locator(".portal-theme-toggle")).toBeVisible();
  78  |   });
  79  | 
  80  |   test("topbar breadcrumb shows HUNTER and current section", async ({ page }) => {
  81  |     await expect(page.locator(".topbar-breadcrumb")).toBeVisible();
  82  |     await expect(page.locator(".topbar-breadcrumb")).toContainText("HUNTER");
  83  |   });
  84  | });
  85  | 
  86  | // ---------------------------------------------------------------------------
  87  | // 2. Sidebar navigation — each section renders without error
  88  | // ---------------------------------------------------------------------------
  89  | 
  90  | test.describe("Admin portal — section navigation", () => {
  91  |   test.beforeEach(async ({ page }) => {
  92  |     await loginAsAdmin(page);
  93  |   });
  94  | 
  95  |   // Map: nav label → expected URL fragment
  96  |   const SECTIONS = [
  97  |     { label: "Overview",       url: "dashboard" },
  98  |     { label: "Launch Center",  url: "launch" },
  99  |     { label: "Clients",        url: "clients" },
  100 |     { label: "Sources",        url: "sources" },
  101 |     { label: "Collections",    url: "collections" },
  102 |     { label: "Hunting Jobs",   url: "jobs" },
  103 |     { label: "IoC Center",     url: "iocs" },
  104 |     { label: "Alerts",         url: "alerts" },
  105 |     { label: "Reports",        url: "reports" },
  106 |     { label: "Platform",       url: "platform" },
  107 |   ];
  108 | 
  109 |   for (const { label, url } of SECTIONS) {
  110 |     test(`clicking "${label}" navigates to /admin/${url}`, async ({ page }) => {
  111 |       const navItem = page.locator(`.portal-nav__item:has-text("${label}")`).first();
  112 |       await navItem.click();
  113 |       await expect(page).toHaveURL(new RegExp(`/admin/${url}`), { timeout: 10_000 });
  114 | 
  115 |       // The clicked item should be active
  116 |       await expect(navItem).toHaveClass(/is-active/);
  117 | 
  118 |       // The main content area should be visible and not show a crash
  119 |       await expect(page.locator(".portal-main")).toBeVisible();
  120 |     });
  121 |   }
  122 | });
  123 | 
  124 | // ---------------------------------------------------------------------------
  125 | // 3. Dashboard stat cards
  126 | // ---------------------------------------------------------------------------
  127 | 
  128 | test.describe("Admin portal — dashboard", () => {
  129 |   test.beforeEach(async ({ page }) => {
  130 |     await loginAsAdmin(page);
  131 |   });
  132 | 
  133 |   test("dashboard renders the portal-page-grid container", async ({ page }) => {
  134 |     await expect(page.locator(".portal-page-grid")).toBeVisible({ timeout: 15_000 });
  135 |   });
  136 | 
  137 |   test("dashboard renders at least one stat card or panel", async ({ page }) => {
  138 |     // Either stat cards or a panel should be present after data loads
  139 |     const hasStatCard = await page.locator(".stat-card, .portal-stat-card, .panel").first().isVisible({ timeout: 10_000 }).catch(() => false);
  140 |     expect(hasStatCard).toBe(true);
  141 |   });
  142 | });
  143 | 
  144 | // ---------------------------------------------------------------------------
  145 | // 4. Sources section
  146 | // ---------------------------------------------------------------------------
  147 | 
  148 | test.describe("Admin portal — Sources", () => {
  149 |   test.beforeEach(async ({ page }) => {
  150 |     await loginAsAdmin(page);
  151 |     await page.click('.portal-nav__item:has-text("Sources")');
  152 |     await page.waitForURL(/\/admin\/sources/, { timeout: 10_000 });
  153 |   });
  154 | 
  155 |   test("Sources panel renders with a heading", async ({ page }) => {
> 156 |     await expect(page.locator(".portal-page-header__title")).toBeVisible({ timeout: 10_000 });
      |                                                              ^ Error: expect(locator).toBeVisible() failed
  157 |   });
  158 | 
  159 |   test("Sources panel has an '+ Add source' button", async ({ page }) => {
  160 |     await expect(page.locator("button:has-text('Add source')")).toBeVisible({ timeout: 10_000 });
  161 |   });
  162 | });
  163 | 
  164 | // ---------------------------------------------------------------------------
  165 | // 5. Alerts section
  166 | // ---------------------------------------------------------------------------
  167 | 
  168 | test.describe("Admin portal — Alerts", () => {
  169 |   test.beforeEach(async ({ page }) => {
  170 |     await loginAsAdmin(page);
  171 |     await page.click('.portal-nav__item:has-text("Alerts")');
  172 |     await page.waitForURL(/\/admin\/alerts/, { timeout: 10_000 });
  173 |   });
  174 | 
  175 |   test("Alerts section renders a panel", async ({ page }) => {
  176 |     await expect(page.locator(".panel, .portal-page-grid")).toBeVisible({ timeout: 10_000 });
  177 |   });
  178 | 
  179 |   test("Alerts section header is visible", async ({ page }) => {
  180 |     await expect(page.locator(".portal-page-header__title, .portal-page-header")).toBeVisible({ timeout: 10_000 });
  181 |   });
  182 | });
  183 | 
  184 | // ---------------------------------------------------------------------------
  185 | // 6. Reports section
  186 | // ---------------------------------------------------------------------------
  187 | 
  188 | test.describe("Admin portal — Reports", () => {
  189 |   test.beforeEach(async ({ page }) => {
  190 |     await loginAsAdmin(page);
  191 |     await page.click('.portal-nav__item:has-text("Reports")');
  192 |     await page.waitForURL(/\/admin\/reports/, { timeout: 10_000 });
  193 |   });
  194 | 
  195 |   test("Reports section renders without error", async ({ page }) => {
  196 |     await expect(page.locator(".portal-main")).toBeVisible();
  197 |     // Should not show a JS error overlay
  198 |     const errorOverlay = await page.locator(".error-overlay, [data-testid='error']").count();
  199 |     expect(errorOverlay).toBe(0);
  200 |   });
  201 | });
  202 | 
  203 | // ---------------------------------------------------------------------------
  204 | // 7. RBAC — client cannot access admin portal
  205 | // ---------------------------------------------------------------------------
  206 | 
  207 | test.describe("Admin portal — RBAC", () => {
  208 |   test("client user is redirected to /login when accessing /admin/dashboard", async ({ page }) => {
  209 |     await loginAsClient(page);
  210 | 
  211 |     // Direct navigation attempt to admin area
  212 |     await page.goto(`${UI_URL}/admin/dashboard`);
  213 |     await expect(page).toHaveURL(/\/login/, { timeout: 10_000 });
  214 |   });
  215 | 
  216 |   test("client user is redirected to /login when accessing /admin/sources", async ({ page }) => {
  217 |     await loginAsClient(page);
  218 |     await page.goto(`${UI_URL}/admin/sources`);
  219 |     await expect(page).toHaveURL(/\/login/, { timeout: 10_000 });
  220 |   });
  221 | });
  222 | 
  223 | // ---------------------------------------------------------------------------
  224 | // 8. Logout from admin portal
  225 | // ---------------------------------------------------------------------------
  226 | 
  227 | test.describe("Admin portal — logout", () => {
  228 |   test("clicking the logout button redirects to /login", async ({ page }) => {
  229 |     await loginAsAdmin(page);
  230 |     await page.click(".portal-logout", { timeout: 10_000 });
  231 |     await expect(page).toHaveURL(/\/login/, { timeout: 10_000 });
  232 |   });
  233 | 
  234 |   test("after logout, the admin portal is no longer accessible", async ({ page }) => {
  235 |     await loginAsAdmin(page);
  236 |     await page.click(".portal-logout");
  237 |     await page.waitForURL(/\/login/);
  238 | 
  239 |     await page.goto(`${UI_URL}/admin/dashboard`);
  240 |     await expect(page).toHaveURL(/\/login/, { timeout: 10_000 });
  241 |   });
  242 | });
  243 | 
```