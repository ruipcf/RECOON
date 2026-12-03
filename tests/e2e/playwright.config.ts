import { defineConfig, devices } from "@playwright/test";

const FRONTEND_URL = process.env.TEST_FRONTEND_URL ?? "http://localhost:3000";

export default defineConfig({
  testDir: "./specs",
  timeout: 60_000,
  retries: process.env.CI ? 2 : 1,
  workers: process.env.CI ? 2 : 1,
  reporter: [
    ["html", { outputFolder: "playwright-report", open: "never" }],
    ["list"],
  ],
  use: {
    baseURL: FRONTEND_URL,
    screenshot: "only-on-failure",
    video: "retain-on-failure",
    trace: "on-first-retry",
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
    },
    {
      name: "firefox",
      use: { ...devices["Desktop Firefox"] },
    },
    {
      name: "chromium-headed",
      use: { ...devices["Desktop Chrome"], headless: false, launchOptions: { slowMo: 400 } },
    },
  ],
});
