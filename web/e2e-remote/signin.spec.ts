import fs from 'node:fs'
import path from 'node:path'
import { expect, test, type Page } from '@playwright/test'

const passwords: Record<string, string> = Object.fromEntries(
  fs
    .readFileSync(path.join(process.env.E2E_CREDS ?? '', 'passwords'), 'utf8')
    .split('\n')
    .filter(Boolean)
    .map((l) => l.split(' ') as [string, string]),
)

/** Signs in through the real login page and the test IdP form (OIDC code flow in the browser). */
async function signIn(page: Page, user: string, provider: RegExp = /^Continue with (Dev|Test) IdP$/) {
  await page.goto('/')
  await page.getByRole('button', { name: provider }).click()
  await page.getByLabel('Username').fill(user)
  await page.getByLabel('Password').fill(passwords[user])
  await page.getByRole('button', { name: 'Sign in' }).click()
}

test('requester signs in, sees the approved e2e package, has no admin pages', async ({ page }) => {
  await signIn(page, 'alice')
  await expect(page.getByTestId('current-user')).toContainText('alice')
  await expect(page.getByRole('link', { name: 'Users & groups' })).toHaveCount(0)
  await page.getByRole('link', { name: 'Requests', exact: true }).click()
  await expect(page.getByRole('link', { name: 'ms', exact: true }).first()).toHaveAttribute('href', '/packages/npm/ms')
})

test('admin opens Users & groups and finds the test users', async ({ page }) => {
  await signIn(page, 'eve')
  await page.getByRole('link', { name: 'Users & groups' }).click()
  await expect(page.getByRole('heading', { name: 'Users & groups', level: 1 })).toBeVisible()
  await page.getByLabel('Search users').fill('alice')
  await expect(page.getByRole('button', { name: /^Show alice@/ })).toBeVisible()
})

test('a user without groups lands on "No access yet" with their email', async ({ page }) => {
  await signIn(page, 'frank', /group required/)
  await expect(page.getByRole('alert')).toContainText('No access yet')
  await expect(page.getByText(/Signed in as frank@/)).toBeVisible()
})
