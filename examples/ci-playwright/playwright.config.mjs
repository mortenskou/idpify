// Playwright settings: one browser (Chromium, for its virtual
// authenticator), one test at a time, IdPify at IDP_URL.
import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  testMatch: "**/*.spec.mjs",
  workers: 1,
  reporter: "list",
  use: {
    baseURL: process.env.IDP_URL ?? "http://localhost:8080",
    trace: "retain-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
