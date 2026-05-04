# Instructions

- Following Playwright test failed.
- Explain why, be concise, respect Playwright best practices.
- Provide a snippet of code with the fix, if possible.

# Test info

- Name: admin-portal.spec.js >> Admin portal — chrome >> logout button is present in sidebar footer
- Location: tests/admin-portal.spec.js:66:3

# Error details

```
Test timeout of 60000ms exceeded while running "beforeEach" hook.
```

```
TimeoutError: page.waitForSelector: Timeout 30000ms exceeded.
Call log:
  - waiting for locator('#login-email') to be visible

```

```
Tearing down "context" exceeded the test timeout of 60000ms.
```