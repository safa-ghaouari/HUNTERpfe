# Instructions

- Following Playwright test failed.
- Explain why, be concise, respect Playwright best practices.
- Provide a snippet of code with the fix, if possible.

# Test info

- Name: auth.spec.js >> Invalid login >> wrong password shows an error banner
- Location: tests/auth.spec.js:140:3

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
Error: page.waitForSelector: Test ended.
Call log:
  - waiting for locator('input[type="email"]') to be visible

```

# Test source

```ts
  1   | /**
  2   |  * E2E — Browser authentication flows
  3   |  *
  4   |  * Tests the Login page UI and full browser-level login/logout cycles.
  5   |  * Requires the React frontend and FastAPI backend to be running.
  6   |  *
  7   |  *   1. Login page structure
  8   |  *   2. Invalid credentials show an error message
  9   |  *   3. Admin login redirects to /admin/dashboard
  10  |  *   4. Client login redirects to /client/dashboard
  11  |  *   5. Already-authenticated redirect (via localStorage seed)
  12  |  *   6. Logout returns the user to /login
  13  |  *   7. Unauthenticated access to protected routes redirects to /login
  14  |  */
  15  | 
  16  | // @ts-check
  17  | const { test, expect } = require("@playwright/test");
  18  | const { API_URL, ADMIN, CLIENT } = require("./helpers");
  19  | 
  20  | const UI_URL = process.env.HUNTER_UI_URL || "http://localhost:3002";
  21  | 
  22  | // ---------------------------------------------------------------------------
  23  | // Helpers
  24  | // ---------------------------------------------------------------------------
  25  | 
  26  | /** Navigate to /login and wait for the form to be present. */
  27  | async function gotoLogin(page) {
  28  |   await page.goto(`${UI_URL}/login`);
> 29  |   await page.waitForSelector('input[type="email"]', { timeout: 30_000 });
      |              ^ Error: page.waitForSelector: Test ended.
  30  | }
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
```