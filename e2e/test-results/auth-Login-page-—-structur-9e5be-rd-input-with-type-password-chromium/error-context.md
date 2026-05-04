# Instructions

- Following Playwright test failed.
- Explain why, be concise, respect Playwright best practices.
- Provide a snippet of code with the fix, if possible.

# Test info

- Name: auth.spec.js >> Login page — structure >> renders a password input with type=password
- Location: tests/auth.spec.js:67:3

# Error details

```
Test timeout of 60000ms exceeded while running "beforeEach" hook.
```

```
TimeoutError: page.waitForSelector: Timeout 30000ms exceeded.
Call log:
  - waiting for locator('input[type="email"]') to be visible

```

```
Tearing down "context" exceeded the test timeout of 60000ms.
```