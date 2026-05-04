# Instructions

- Following Playwright test failed.
- Explain why, be concise, respect Playwright best practices.
- Provide a snippet of code with the fix, if possible.

# Test info

- Name: client-portal.spec.js >> Client portal — section navigation >> clicking "Overview" navigates to /client/dashboard
- Location: tests/client-portal.spec.js:96:5

# Error details

```
Test timeout of 60000ms exceeded while running "beforeEach" hook.
```

```
TimeoutError: page.waitForSelector: Timeout 30000ms exceeded.
Call log:
  - waiting for locator('#login-email') to be visible
    - locator resolved to visible <input value="" required="" type="email" id="login-email" class="login-input" autocomplete="email" placeholder="you@company.com"/>

```

```
Tearing down "context" exceeded the test timeout of 60000ms.
```

# Page snapshot

```yaml
- generic [ref=e3]:
  - generic [ref=e5]:
    - generic [ref=e6]: H
    - generic [ref=e7]: Threat Intelligence Operations
    - heading "HUNTER" [level=1] [ref=e8]
    - paragraph [ref=e9]: Multi-tenant threat intelligence workspace for collection, hunting, correlation, alerting, and executive reporting.
    - generic [ref=e10]:
      - generic [ref=e11]:
        - generic [ref=e12]: 24/7
        - generic [ref=e13]: SOC coverage
      - generic [ref=e14]:
        - generic [ref=e15]: RBAC
        - generic [ref=e16]: Scoped access
      - generic [ref=e17]:
        - generic [ref=e18]: Live
        - generic [ref=e19]: Hunt operations
    - generic [ref=e20]: Threat Intelligence Operations Platform
  - generic [ref=e22]:
    - generic [ref=e23]: Secure Access
    - heading "Sign in" [level=2] [ref=e24]
    - paragraph [ref=e25]: Use your real HUNTER account. Authentication is wired to the live backend.
    - generic [ref=e26]:
      - generic [ref=e27]:
        - generic [ref=e28]: Email address
        - textbox "Email address" [ref=e29]:
          - /placeholder: you@company.com
      - generic [ref=e30]:
        - generic [ref=e31]:
          - generic [ref=e32]: Password
          - button "Managed by SOC" [ref=e33] [cursor=pointer]
        - generic [ref=e34]:
          - textbox "Password" [ref=e35]:
            - /placeholder: Enter your password
          - button "SHOW" [ref=e36] [cursor=pointer]
      - button "Sign in" [ref=e37] [cursor=pointer]
    - generic [ref=e38]: Protected by RBAC | TLS | audit logging
    - generic "Preview credentials" [ref=e39]:
      - generic [ref=e40]: Preview credentials
      - generic [ref=e41]:
        - button "SOC Admin soc.admin@hunter.local" [ref=e42] [cursor=pointer]:
          - generic [ref=e43]: SOC Admin
          - generic [ref=e44]: soc.admin@hunter.local
        - button "Client client.preview@hunter.local" [ref=e45] [cursor=pointer]:
          - generic [ref=e46]: Client
          - generic [ref=e47]: client.preview@hunter.local
```