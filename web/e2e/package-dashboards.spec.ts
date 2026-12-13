import { expect, test, type Page } from '@playwright/test'

// Matches MOCK_NOW in src/mocks/data.ts; all relative dates ("59 days ago", "6 days left") derive from it.
const NOW = new Date('2026-12-08T12:00:00Z')

async function signIn(page: Page, path: string) {
  await page.clock.setFixedTime(NOW)
  await page.goto('/')
  await page.getByRole('button', { name: 'Continue with Acme SSO' }).click()
  await expect(page.getByTestId('current-user')).toHaveText('Alice Example')
  await page.goto(path)
}

test('package page renders versions, scans and aliases', async ({ page }) => {
  await signIn(page, '/packages/terraform/hashicorp%2Faws')
  await expect(page.getByRole('heading', { name: 'hashicorp/aws' })).toBeVisible()
  await expect(page.getByRole('main')).toMatchAriaSnapshot({ name: 'package-page.aria.yml' })
})

test('revoke flow: reason required, success state, focus handling', async ({ page }) => {
  await signIn(page, '/packages/terraform/hashicorp%2Faws')
  const revoke = page.getByRole('button', { name: 'Revoke version 5.81.0' })
  await expect(page.getByRole('button', { name: 'Revoke version 5.79.0' })).toHaveCount(0) // infra feed, not ours

  await revoke.click()
  const dialog = page.getByRole('dialog', { name: 'Revoke 5.81.0' })
  await expect(dialog).toBeVisible()
  await expect(dialog.getByLabel('Reason (required)')).toBeFocused()

  await dialog.getByRole('button', { name: 'Revoke version' }).click()
  await expect(dialog.getByRole('alert')).toHaveText('A reason is required.')

  // Escape cancels and returns focus to the opener.
  await page.keyboard.press('Escape')
  await expect(dialog).toHaveCount(0)
  await expect(revoke).toBeFocused()

  await revoke.click()
  await dialog.getByLabel('Reason (required)').fill('Advisory GHSA-xxxx')
  await dialog.getByRole('button', { name: 'Revoke version' }).click()

  await expect(dialog).toHaveCount(0)
  await expect(page.getByRole('status').filter({ hasText: 'revoked' })).toHaveText('Version 5.81.0 revoked.')
  await expect(page.getByRole('button', { name: 'Revoke version 5.81.0' })).toHaveCount(0)
  await expect(page.getByRole('row', { name: /^5\.81\.0/ })).toContainText('dev: revoked 2026-12-08')
})

test('dashboards render all panels from the stats endpoints', async ({ page }) => {
  await signIn(page, '/dashboards')
  await expect(page.getByRole('table', { name: /expires within 14 days/ })).toBeVisible()
  await expect(page.getByRole('table', { name: /fail or error verdict/ })).toBeVisible()
  await expect(page.getByRole('main')).toMatchAriaSnapshot({ name: 'dashboards.aria.yml' })
})
