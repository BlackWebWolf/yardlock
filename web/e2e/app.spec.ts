import { expect, test } from '@playwright/test'

test('log in, search, open a package page, log out', async ({ page }) => {
  await page.goto('/')
  await page.getByRole('button', { name: 'Sign in' }).click()

  await expect(page.getByTestId('current-user')).toHaveText('Alice Example')
  await expect(page.getByRole('navigation', { name: 'Main' }).getByRole('link')).toHaveText([
    'Packages',
    'Requests',
    'Approvals',
    'Dashboards',
  ])

  await page.getByLabel('Format').selectOption('terraform')
  await page.getByLabel('Search packages').fill('aws')
  await page.getByLabel('Search packages').press('Enter')
  const results = page.getByRole('list', { name: 'Search results' })
  await expect(results.getByRole('listitem')).toHaveCount(1)

  await results.getByRole('link', { name: 'hashicorp/aws' }).click()
  await expect(page).toHaveURL(/\/packages\/terraform\/hashicorp%2Faws$/)
  await expect(page.getByRole('heading', { name: 'hashicorp/aws' })).toBeVisible()
  await expect(page.getByRole('rowheader', { name: '5.80.0' })).toBeVisible()

  await page.getByRole('button', { name: 'Log out' }).click()
  await expect(page.getByRole('button', { name: 'Sign in' })).toBeVisible()
})

test('account page lists sessions and logs out everywhere', async ({ page }) => {
  await page.goto('/')
  await page.getByRole('button', { name: 'Sign in' }).click()
  await page.getByRole('link', { name: 'Account' }).click()

  await expect(page.getByRole('heading', { name: 'Account' })).toBeVisible()
  const sessions = page.getByRole('table', { name: 'Active sessions' })
  await expect(sessions.getByRole('rowheader', { name: /Firefox on macOS.*this session/ })).toBeVisible()
  await expect(sessions.getByRole('rowheader', { name: 'Chrome on Linux' })).toBeVisible()

  await page.getByRole('button', { name: 'Log out everywhere' }).click()
  await expect(page.getByRole('button', { name: 'Sign in' })).toBeVisible()
})
