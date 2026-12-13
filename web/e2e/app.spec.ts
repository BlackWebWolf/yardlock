import { expect, test } from '@playwright/test'

test('log in, search, open a package page, log out', async ({ page }) => {
  await page.goto('/')
  await page.getByRole('button', { name: 'Continue with Acme SSO' }).click()

  await expect(page.getByTestId('current-user')).toHaveText('Alice Example')
  await expect(page.getByRole('navigation', { name: 'Main' }).getByRole('link')).toHaveText([
    'Requests',
    /^Approvals/,
    'Packages',
    'Dashboards',
    'Audit',
    'Reports',
    'Account',
  ])
  await expect(page.getByRole('link', { name: 'Approvals' })).toHaveAccessibleName(/^Approvals\s+\d+ waiting$/)

  await page.getByLabel('Format').selectOption('terraform')
  await page.getByLabel('Search packages').fill('aws')
  await page.getByLabel('Search packages').press('Enter')
  const results = page.getByRole('list', { name: 'Search results' })
  await expect(results.getByRole('listitem')).toHaveCount(1)

  await results.getByRole('link', { name: 'hashicorp/aws' }).click()
  await expect(page).toHaveURL(/\/packages\/terraform\/hashicorp%2Faws$/)
  await expect(page.getByRole('heading', { name: 'hashicorp/aws' })).toBeVisible()
  await expect(page.getByRole('rowheader', { name: '5.80.0' })).toBeVisible()

  await page.getByRole('button', { name: /Alice Example/ }).click()
  await page.getByRole('button', { name: 'Log out' }).click()
  await expect(page.getByRole('button', { name: 'Continue with Acme SSO' })).toBeVisible()
})

test('account page lists sessions and logs out everywhere', async ({ page }) => {
  await page.goto('/')
  await page.getByRole('button', { name: 'Continue with Acme SSO' }).click()
  await page.getByRole('link', { name: 'Account' }).click()

  await expect(page.getByRole('heading', { name: 'Account' })).toBeVisible()
  const sessions = page.getByRole('table', { name: 'Active sessions' })
  await expect(sessions.getByRole('rowheader', { name: /Firefox on macOS.*this session/ })).toBeVisible()
  await expect(sessions.getByRole('rowheader', { name: 'Chrome on Linux' })).toBeVisible()

  await page.getByRole('button', { name: 'Log out everywhere' }).click()
  await expect(page.getByRole('button', { name: 'Continue with Acme SSO' })).toBeVisible()
})

test('API tokens: create from the user menu, copy once, revoke', async ({ page }) => {
  await page.goto('/')
  await page.getByRole('button', { name: 'Continue with Acme SSO' }).click()
  await page.getByRole('button', { name: /Alice Example/ }).click()
  await page.getByRole('link', { name: 'API tokens' }).click()
  await expect(page.getByRole('heading', { name: 'API tokens', level: 1 })).toBeVisible()

  await page.getByLabel('Name').fill('ci laptop')
  await page.getByRole('button', { name: 'Create token' }).click()
  const dialog = page.getByRole('dialog', { name: 'Token “ci laptop” created' })
  await expect(dialog.getByRole('textbox', { name: 'Token' })).toHaveValue(/^ylk_[0-9A-Za-z]{43}$/)
  await expect(dialog).toContainText('export YARDLOCK_TOKEN=ylk_')
  await dialog.getByRole('button', { name: 'Done' }).click()

  const tokens = page.getByRole('table', { name: 'Your tokens' })
  await tokens.getByRole('button', { name: 'Revoke ci laptop' }).click()
  await page.getByRole('dialog', { name: 'Revoke “ci laptop”' }).getByRole('button', { name: 'Revoke token' }).click()
  await expect(tokens.getByRole('rowheader', { name: 'ci laptop' })).toHaveCount(0)
})

test('theme toggle and the keyboard shortcut sheet', async ({ page }) => {
  await page.goto('/')
  await page.getByRole('button', { name: 'Continue with Acme SSO' }).click()
  await expect(page.getByTestId('current-user')).toHaveText('Alice Example')
  const theme = page.getByRole('button', { name: /^Colour theme/ })
  await expect(theme).toHaveAccessibleName('Colour theme: System')
  await theme.click()
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light')
  await theme.click()
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
  await page.reload()
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
  await expect(page.getByTestId('current-user')).toHaveText('Alice Example')

  await page.keyboard.press('?')
  const sheet = page.getByRole('dialog', { name: 'Keyboard shortcuts' })
  await expect(sheet.getByRole('region', { name: 'Approval queue' })).toContainText('Approve selected')
  await page.keyboard.press('Escape')
  await expect(sheet).toHaveCount(0)
  await page.keyboard.press('g')
  await page.keyboard.press('a')
  await expect(page.getByRole('heading', { name: 'Approvals', level: 1 })).toBeVisible()
})
