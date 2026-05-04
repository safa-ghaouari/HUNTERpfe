# Instructions

- Following Playwright test failed.
- Explain why, be concise, respect Playwright best practices.
- Provide a snippet of code with the fix, if possible.

# Test info

- Name: admin-portal.spec.js >> Admin portal — chrome >> theme toggle button is present
- Location: tests/admin-portal.spec.js:70:3

# Error details

```
Test timeout of 60000ms exceeded while running "beforeEach" hook.
```

```
TimeoutError: page.waitForSelector: Timeout 15000ms exceeded.
Call log:
  - waiting for locator('.portal-nav__item') to be visible
    - locator resolved to 16 elements. Proceeding with the first one: <button class="portal-nav__item is-active">…</button>

```

```
Test timeout of 60000ms exceeded.
```

```
Fixture "trace recording" timeout of 60000ms exceeded during teardown.
```