# Instructions

- Following Playwright test failed.
- Explain why, be concise, respect Playwright best practices.
- Provide a snippet of code with the fix, if possible.

# Test info

- Name: auth.spec.js >> Preview credential buttons >> second button fills in the Client email
- Location: tests/auth.spec.js:128:3

# Error details

```
Test timeout of 60000ms exceeded.
```

```
Test timeout of 60000ms exceeded.
```

```
Fixture "trace recording" timeout of 60000ms exceeded during teardown.
```

```
Error: locator._expect: Target page, context or browser has been closed
```

# Test source

```ts
  31  | 
  32  | /**
  33  |  * Fill and submit the login form.
  34  |  * Returns after the form submission resolves (navigation or error).
  35  |  */
  36  | async function submitLogin(page, email, password) {
  37  |   await page.fill('#login-email', email);
  38  |   await page.fill('#login-password', password);
  39  |   await page.click('button[type="submit"]');
  40  | }
  41  | 
  42  | // ---------------------------------------------------------------------------
  43  | // 1. Login page structure
  44  | // ---------------------------------------------------------------------------
  45  | 
  46  | test.describe("Login page — structure", () => {
  47  |   test.beforeEach(async ({ page }) => {
  48  |     await gotoLogin(page);
  49  |   });
  50  | 
  51  |   test("renders the HUNTER brand", async ({ page }) => {
  52  |     await expect(page.locator(".login-brand")).toHaveText("HUNTER");
  53  |   });
  54  | 
  55  |   test("renders the 'Secure Access' eyebrow", async ({ page }) => {
  56  |     await expect(page.locator(".portal-eyebrow")).toHaveText("Secure Access");
  57  |   });
  58  | 
  59  |   test("renders a Sign in heading", async ({ page }) => {
  60  |     await expect(page.locator(".login-form-title")).toHaveText("Sign in");
  61  |   });
  62  | 
  63  |   test("renders an email input", async ({ page }) => {
  64  |     await expect(page.locator('#login-email')).toBeVisible();
  65  |   });
  66  | 
  67  |   test("renders a password input with type=password", async ({ page }) => {
  68  |     const pw = page.locator('#login-password');
  69  |     await expect(pw).toBeVisible();
  70  |     await expect(pw).toHaveAttribute("type", "password");
  71  |   });
  72  | 
  73  |   test("renders a submit button labelled 'Sign in'", async ({ page }) => {
  74  |     const btn = page.locator('button[type="submit"]');
  75  |     await expect(btn).toBeVisible();
  76  |     await expect(btn).toHaveText("Sign in");
  77  |   });
  78  | 
  79  |   test("renders the preview credentials section", async ({ page }) => {
  80  |     await expect(page.locator(".login-preview")).toBeVisible();
  81  |   });
  82  | 
  83  |   test("renders two preview credential buttons", async ({ page }) => {
  84  |     await expect(page.locator(".login-preview__btn")).toHaveCount(2);
  85  |   });
  86  | });
  87  | 
  88  | // ---------------------------------------------------------------------------
  89  | // 2. Show / hide password toggle
  90  | // ---------------------------------------------------------------------------
  91  | 
  92  | test.describe("Show/hide password toggle", () => {
  93  |   test("SHOW button changes password input type to text", async ({ page }) => {
  94  |     await gotoLogin(page);
  95  |     await page.click(".login-show-btn");
  96  |     await expect(page.locator('#login-password')).toHaveAttribute("type", "text");
  97  |   });
  98  | 
  99  |   test("SHOW then HIDE restores password input type", async ({ page }) => {
  100 |     await gotoLogin(page);
  101 |     await page.click(".login-show-btn"); // → text
  102 |     await page.click(".login-show-btn"); // → password
  103 |     await expect(page.locator('#login-password')).toHaveAttribute("type", "password");
  104 |   });
  105 | 
  106 |   test("button label alternates between SHOW and HIDE", async ({ page }) => {
  107 |     await gotoLogin(page);
  108 |     const btn = page.locator(".login-show-btn");
  109 |     await expect(btn).toHaveText("SHOW");
  110 |     await btn.click();
  111 |     await expect(btn).toHaveText("HIDE");
  112 |     await btn.click();
  113 |     await expect(btn).toHaveText("SHOW");
  114 |   });
  115 | });
  116 | 
  117 | // ---------------------------------------------------------------------------
  118 | // 3. Preview credential buttons
  119 | // ---------------------------------------------------------------------------
  120 | 
  121 | test.describe("Preview credential buttons", () => {
  122 |   test("first button fills in the SOC Admin email", async ({ page }) => {
  123 |     await gotoLogin(page);
  124 |     await page.locator(".login-preview__btn").first().click();
  125 |     await expect(page.locator('#login-email')).toHaveValue("soc.admin@hunter.local");
  126 |   });
  127 | 
  128 |   test("second button fills in the Client email", async ({ page }) => {
  129 |     await gotoLogin(page);
  130 |     await page.locator(".login-preview__btn").nth(1).click();
> 131 |     await expect(page.locator('#login-email')).toHaveValue("client.preview@hunter.local");
      |                                                ^ Error: locator._expect: Target page, context or browser has been closed
  132 |   });
  133 | });
  134 | 
  135 | // ---------------------------------------------------------------------------
  136 | // 4. Invalid login shows error
  137 | // ---------------------------------------------------------------------------
  138 | 
  139 | test.describe("Invalid login", () => {
  140 |   test("wrong password shows an error banner", async ({ page }) => {
  141 |     await gotoLogin(page);
  142 |     await submitLogin(page, ADMIN.email, "completely-wrong-password");
  143 |     await expect(page.locator(".login-error")).toBeVisible({ timeout: 10_000 });
  144 |   });
  145 | 
  146 |   test("unknown email shows an error banner", async ({ page }) => {
  147 |     await gotoLogin(page);
  148 |     await submitLogin(page, "nobody@hunter.invalid", "anything");
  149 |     await expect(page.locator(".login-error")).toBeVisible({ timeout: 10_000 });
  150 |   });
  151 | 
  152 |   test("submit button shows 'Signing in…' while request is pending", async ({ page }) => {
  153 |     await gotoLogin(page);
  154 |     await page.fill('#login-email', ADMIN.email);
  155 |     await page.fill('#login-password', "slow-request-trigger");
  156 | 
  157 |     // Intercept the login API call and delay it slightly so we can observe the label
  158 |     await page.route(`${API_URL}/auth/login`, async (route) => {
  159 |       await new Promise((r) => setTimeout(r, 300));
  160 |       await route.continue();
  161 |     });
  162 | 
  163 |     const btn = page.locator('button[type="submit"]');
  164 |     await btn.click();
  165 |     // Button should transition to loading state immediately
  166 |     await expect(btn).toHaveText("Signing in...", { timeout: 1_000 });
  167 |   });
  168 | });
  169 | 
  170 | // ---------------------------------------------------------------------------
  171 | // 5. Successful login — admin
  172 | // ---------------------------------------------------------------------------
  173 | 
  174 | test.describe("Admin login flow", () => {
  175 |   test("admin credentials redirect to /admin/dashboard", async ({ page }) => {
  176 |     await gotoLogin(page);
  177 |     await submitLogin(page, ADMIN.email, ADMIN.password);
  178 |     await expect(page).toHaveURL(/\/admin\/dashboard/, { timeout: 15_000 });
  179 |   });
  180 | 
  181 |   test("admin portal shows 'Overview' heading after login", async ({ page }) => {
  182 |     await gotoLogin(page);
  183 |     await submitLogin(page, ADMIN.email, ADMIN.password);
  184 |     await page.waitForURL(/\/admin\/dashboard/, { timeout: 15_000 });
  185 |     // Admin portal renders a heading with the section title
  186 |     await expect(page.locator(".portal-page-header__title, h1, h2").first()).toBeVisible();
  187 |   });
  188 | });
  189 | 
  190 | // ---------------------------------------------------------------------------
  191 | // 6. Successful login — client
  192 | // ---------------------------------------------------------------------------
  193 | 
  194 | test.describe("Client login flow", () => {
  195 |   test("client credentials redirect to /client/dashboard", async ({ page }) => {
  196 |     await gotoLogin(page);
  197 |     await submitLogin(page, CLIENT.email, CLIENT.password);
  198 |     await expect(page).toHaveURL(/\/client\/dashboard/, { timeout: 15_000 });
  199 |   });
  200 | });
  201 | 
  202 | // ---------------------------------------------------------------------------
  203 | // 7. Logout
  204 | // ---------------------------------------------------------------------------
  205 | 
  206 | test.describe("Logout", () => {
  207 |   test("admin logout navigates to /login", async ({ page }) => {
  208 |     // Log in first
  209 |     await gotoLogin(page);
  210 |     await submitLogin(page, ADMIN.email, ADMIN.password);
  211 |     await page.waitForURL(/\/admin\/dashboard/, { timeout: 15_000 });
  212 | 
  213 |     // Find and click the logout button in the portal shell
  214 |     const logoutBtn = page.locator('.portal-logout, [aria-label="Sign out"]');
  215 |     await logoutBtn.first().click({ timeout: 15_000 });
  216 |     await expect(page).toHaveURL(/\/login/, { timeout: 10_000 });
  217 |   });
  218 | });
  219 | 
  220 | // ---------------------------------------------------------------------------
  221 | // 8. Protected route redirect
  222 | // ---------------------------------------------------------------------------
  223 | 
  224 | test.describe("Protected routes", () => {
  225 |   test("unauthenticated visit to /admin/dashboard redirects to /login", async ({ page }) => {
  226 |     // Clear any stored session
  227 |     await page.goto(`${UI_URL}/login`);
  228 |     await page.evaluate(() => localStorage.clear());
  229 | 
  230 |     await page.goto(`${UI_URL}/admin/dashboard`);
  231 |     await expect(page).toHaveURL(/\/login/, { timeout: 10_000 });
```