# Instructions

- Following Playwright test failed.
- Explain why, be concise, respect Playwright best practices.
- Provide a snippet of code with the fix, if possible.

# Test info

- Name: client-portal.spec.js >> Client portal — chrome >> user email is shown in the user card
- Location: tests/client-portal.spec.js:70:3

# Error details

```
Test timeout of 60000ms exceeded while running "beforeEach" hook.
```

```
Test timeout of 60000ms exceeded.
```

```
TimeoutError: page.waitForSelector: Timeout 15000ms exceeded.
Call log:
  - waiting for locator('.portal-nav__item') to be visible
    - locator resolved to 3 elements. Proceeding with the first one: <button class="portal-nav__item is-active">…</button>

```

```
Fixture "trace recording" timeout of 60000ms exceeded during teardown.
```