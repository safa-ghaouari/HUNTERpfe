# Instructions

- Following Playwright test failed.
- Explain why, be concise, respect Playwright best practices.
- Provide a snippet of code with the fix, if possible.

# Test info

- Name: client-portal.spec.js >> Client portal — chrome >> logout button is present in sidebar footer
- Location: tests/client-portal.spec.js:66:3

# Error details

```
Test timeout of 60000ms exceeded while running "beforeEach" hook.
```

```
Tearing down "context" exceeded the test timeout of 60000ms.
```

```
TimeoutError: page.waitForSelector: Timeout 30000ms exceeded.
Call log:
  - waiting for locator('#login-email') to be visible
    - locator resolved to visible <input value="" required="" type="email" id="login-email" class="login-input" autocomplete="email" placeholder="you@company.com"/>

```

```
Fixture "trace recording" timeout of 60000ms exceeded during teardown.
```