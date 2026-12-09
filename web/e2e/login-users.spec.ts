import { expect, test, type Page } from '@playwright/test'

async function as(page: Page, user: string, path: string) {
  await page.goto('/')
  await page.evaluate((u) => sessionStorage.setItem('yardlock_mock_session', u), user)
  await page.goto(path)
}

test('login page: providers, Google button, error state, keyboard', async ({ page }) => {
  await page.goto('/?login_error=domain_not_allowed')
  await expect(page.getByRole('alert')).toContainText('This account is not allowed')
  await expect(page).toHaveURL(/\/$/)
  const google = page.getByRole('button', { name: 'Sign in with Google' })
  await expect(google).toBeVisible()
  await expect(google.locator('img')).toHaveAttribute('src', /^\/assets\/google-g-.*\.svg$/)
  await page.keyboard.press('Tab')
  await expect(page.getByRole('button', { name: 'Continue with Acme SSO' })).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(page.getByTestId('current-user')).toHaveText('Alice Example')
  await expect(page.getByRole('link', { name: 'Users & groups' })).toHaveCount(0)
})

test('admin assigns and removes a group with a reason', async ({ page }) => {
  await as(page, 'eve', '/admin/users')
  await expect(page.getByRole('heading', { name: 'Users & groups', level: 1 })).toBeVisible()
  await expect(page.getByRole('link', { name: 'Users & groups' })).toBeVisible()
  await page.getByLabel('Search users').fill('bob')
  await page.getByRole('button', { name: 'Show bob@example.com (google)' }).click()

  await page.getByLabel('Add group').selectOption('revokers')
  await page.getByRole('button', { name: 'Assign', exact: true }).click()
  const assign = page.getByRole('dialog', { name: 'Assign revokers' })
  await assign.getByLabel('Reason (required)').fill('Incident rota')
  await assign.getByRole('button', { name: 'Assign group' }).click()
  await expect(page.getByText('Assigned revokers to bob@example.com.')).toBeVisible()
  await expect(page.getByRole('list', { name: 'Audit trail' })).toContainText('Incident rota')

  await page.getByRole('button', { name: 'Remove revokers' }).click()
  const remove = page.getByRole('dialog', { name: 'Remove revokers' })
  await remove.getByLabel('Reason (required)').fill('Rota over')
  await remove.getByRole('button', { name: 'Remove group' }).click()
  await expect(page.getByRole('button', { name: 'Remove revokers' })).toHaveCount(0)
  await expect(page.getByRole('list', { name: 'Audit trail' })).toContainText('Rota over')
})

test('the users page is not offered to non-admins', async ({ page }) => {
  await as(page, 'alice', '/admin/users')
  await expect(page.getByRole('heading', { name: 'Not found' })).toBeVisible()
  await expect(page.getByRole('link', { name: 'Users & groups' })).toHaveCount(0)
})
