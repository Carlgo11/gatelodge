import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: ".",
  testMatch: "*.e2e.ts",
  outputDir: "/tmp/results",
  forbidOnly: true,
  retries: 0,
  fullyParallel: true,
  workers: 4,
  timeout: 20_000,
  reporter: "list",
  // Traces and screenshots could retain codes or assertions.
  use: { channel: "chromium", trace: "off", screenshot: "off", video: "off" },
});
