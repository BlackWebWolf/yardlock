import { defineConfig, devices } from '@playwright/test'

// UI specs against a running Yardlock (deploy/e2e/run.sh): E2E_URL, E2E_CREDS (dir with the test users' passwords).
// E2E_INSECURE_TLS=1 for local stacks whose CA Chromium does not trust.
export default defineConfig({
  testDir: 'e2e-remote',
  fullyParallel: false,
  workers: 1,
  timeout: 60_000,
  reporter: [['list'], ['junit', { outputFile: process.env.PLAYWRIGHT_JUNIT_OUTPUT_NAME || 'test-results/ui.junit.xml' }]],
  use: {
    baseURL: process.env.E2E_URL,
    ignoreHTTPSErrors: process.env.E2E_INSECURE_TLS === '1',
    trace: 'retain-on-failure',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
})
