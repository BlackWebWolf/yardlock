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

test('admin changes several groups at once, grants admin after confirming, and removes it', async ({ page }) => {
  await as(page, 'eve', '/admin/users')
  await expect(page.getByRole('heading', { name: 'Users & groups', level: 1 })).toBeVisible()
  await expect(page.getByRole('link', { name: 'Users & groups' })).toBeVisible()
  await page.getByLabel('Search users').fill('bob')
  await page.getByRole('button', { name: 'Show bob@example.com (google)' }).click()

  await page.getByRole('button', { name: 'Change groups' }).click()
  const dialog = page.getByRole('dialog', { name: 'Change groups of bob@example.com' })
  await expect(dialog.getByRole('checkbox', { name: 'infra-approvers' })).toBeDisabled()
  await dialog.getByRole('checkbox', { name: 'revokers' }).check()
  await dialog.getByRole('checkbox', { name: 'admins' }).check()
  await dialog.getByRole('checkbox', { name: 'dev-approvers' }).uncheck()
  await dialog.getByLabel('Reason (required)').fill('Incident rota')
  await dialog.getByRole('button', { name: 'Save groups' }).click()
  await expect(dialog.getByRole('alert')).toContainText('bob@example.com will be able to grant any group, including admin.')
  await dialog.getByRole('button', { name: 'Grant admin' }).click()
  await expect(page.getByText('Groups of bob@example.com: added admins, revokers; removed dev-approvers')).toBeVisible()
  const trail = page.getByRole('list', { name: 'Audit trail' })
  await expect(trail).toContainText('Granted admin')
  await expect(trail).toContainText('Incident rota')

  await page.getByRole('button', { name: 'Change groups' }).click()
  await dialog.getByRole('checkbox', { name: 'admins' }).uncheck()
  await dialog.getByLabel('Reason (required)').fill('Rota over')
  await dialog.getByRole('button', { name: 'Save groups' }).click()
  await expect(page.getByText('Groups of bob@example.com: removed admins')).toBeVisible()
  await expect(trail).toContainText('Revoked admin')
  await expect(trail).toContainText('Rota over')
})

test('the groups dialog fits and scrolls on a short window', async ({ page }) => {
  await page.setViewportSize({ width: 1024, height: 480 })
  await as(page, 'eve', '/admin/users')
  await page.getByRole('button', { name: 'Grant access to newcomer@gmail.com' }).click()
  const dialog = page.getByRole('dialog', { name: 'Grant access to newcomer@gmail.com' })
  const box = await dialog.boundingBox()
  expect(box && box.y + box.height).toBeLessThanOrEqual(480)
  await dialog.getByRole('button', { name: 'Grant access' }).scrollIntoViewIfNeeded()
  await expect(dialog.getByRole('button', { name: 'Grant access' })).toBeInViewport()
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
  await grant.getByRole('checkbox', { name: 'developers' }).check()
  await grant.getByRole('checkbox', { name: 'dev-approvers' }).check()
  await expect(grant.getByRole('group', { name: 'Groups' })).toMatchAriaSnapshot({ name: 'grant-dialog-groups.aria.yml' })
  await grant.getByLabel('Reason (required)').fill('New maintainer')
  await grant.getByRole('button', { name: 'Grant access' }).click()
  await expect(page.getByText('Granted dev-approvers, developers to newcomer@gmail.com. They get in at their next sign-in.')).toBeVisible()
  await page.getByRole('button', { name: 'Show newcomer@gmail.com (google)' }).click()
  await expect(page.getByRole('list', { name: 'Audit trail' })).toContainText('New maintainer')

  await page.getByRole('button', { name: 'Dismiss contractor.kim@gmail.com' }).click()
  await page.getByRole('dialog', { name: 'Dismiss contractor.kim@gmail.com' }).getByRole('button', { name: 'Dismiss request' }).click()
  await expect(page.getByText('Dismissed the request from contractor.kim@gmail.com.')).toBeVisible()
  await expect(page.getByRole('table', { name: /Waiting for access/ })).toHaveCount(0)
})
