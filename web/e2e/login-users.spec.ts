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

test('login page names the account that is waiting for access', async ({ page }) => {
  await page.goto('/?login_error=no_groups')
  await expect(page.getByRole('alert')).toContainText('No access yet')
  await expect(page.getByTestId('pending-email')).toHaveText(
    'Signed in as newcomer@gmail.com. An administrator must grant access before you can use Yardlock; sign in again once they have.',
  )
  await expect(page).toHaveURL(/\/$/)
})

test('admin grants access from the waiting list and dismisses another request', async ({ page }) => {
  await as(page, 'eve', '/admin/users')
  const waiting = page.getByRole('table', { name: /Waiting for access/ })
  await expect(waiting.getByRole('row')).toHaveCount(3)
  await waiting.getByRole('button', { name: 'Grant access to newcomer@gmail.com' }).click()
  const grant = page.getByRole('dialog', { name: 'Grant access to newcomer@gmail.com' })
  await grant.getByLabel('Group').selectOption('dev-approvers')
  await grant.getByLabel('Reason (required)').fill('New maintainer')
  await grant.getByRole('button', { name: 'Grant access' }).click()
  await expect(page.getByText('Granted dev-approvers to newcomer@gmail.com. They get in at their next sign-in.')).toBeVisible()
  await page.getByRole('button', { name: 'Show newcomer@gmail.com (google)' }).click()
  await expect(page.getByRole('list', { name: 'Audit trail' })).toContainText('New maintainer')

  await page.getByRole('button', { name: 'Dismiss contractor.kim@gmail.com' }).click()
  await page.getByRole('dialog', { name: 'Dismiss contractor.kim@gmail.com' }).getByRole('button', { name: 'Dismiss request' }).click()
  await expect(page.getByText('Dismissed the request from contractor.kim@gmail.com.')).toBeVisible()
  await expect(page.getByRole('table', { name: /Waiting for access/ })).toHaveCount(0)
})
