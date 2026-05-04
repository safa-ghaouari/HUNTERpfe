// @ts-check
const { defineConfig, devices } = require("@playwright/test");

/**
 * HUNTER Playwright E2E configuration.
 *
 * Environment variables (override via .env or shell):
 *   HUNTER_API_URL   – Backend FastAPI base URL  (default: http://localhost:8000)
 *   HUNTER_UI_URL    – React frontend base URL   (default: http://localhost:3002)
 *   ADMIN_EMAIL      – Bootstrap admin email      (default: soc.admin@hunter.local)
 *   ADMIN_PASSWORD   – Bootstrap admin password   (default: Hunter@SOC2024!)
 *   CLIENT_EMAIL     – Bootstrap client email     (default: client.preview@hunter.local)
 *   CLIENT_PASSWORD  – Bootstrap client password  (default: Hunter@Client2024!)
 */

module.exports = defineConfig({
  testDir: "./tests",
  timeout: 60_000,
  expect: { timeout: 15_000 },
  fullyParallel: false,          // pipeline tests share state — keep sequential
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: [["list"], ["html", { open: "never", outputFolder: "playwright-report" }]],

  use: {
    baseURL: process.env.HUNTER_UI_URL || "http://localhost:3002",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    video: "retain-on-failure",
  },

  projects: [
    {
      name: "api",
      testMatch: "**/api-pipeline.spec.js",
      use: {
        // API-only project: no browser needed, just Playwright's request fixtures.
        baseURL: process.env.HUNTER_API_URL || "http://localhost:8000",
      },
    },
    {
      name: "chromium",
      testMatch: ["**/auth.spec.js", "**/admin-portal.spec.js", "**/client-portal.spec.js"],
      use: {
        ...devices["Desktop Chrome"],
        baseURL: process.env.HUNTER_UI_URL || "http://localhost:3002",
      },
    },
  ],
});
