import { expect, test, type Page } from '@playwright/test'

const NOW = new Date('2026-12-08T12:00:00Z')
const AWS = '/packages/terraform/hashicorp%2Faws'

/** The mock world lives in sessionStorage, so switching user = set the session value and reload. */
async function signInAs(page: Page, user: 'alice' | 'bob' | 'carol', path: string) {
  await page.clock.setFixedTime(NOW)
  await page.goto('/')
  await page.evaluate((u) => sessionStorage.setItem('yardlock_mock_session', u), user)
  await page.goto(path)
}

/** Bob files a request for aws 5.60.0 into dev through the real form, starting from the package page. */
async function bobRequests(page: Page): Promise<string> {
  await signInAs(page, 'bob', AWS)
  await page.getByRole('link', { name: 'Request version 5.60.0' }).click()
  await expect(page.getByRole('heading', { name: 'Request a version' })).toBeVisible()
  await expect(page.getByLabel('Package', { exact: true })).toHaveValue('hashicorp/aws')
  await expect(page.getByLabel('Version(s)')).toHaveValue('5.60.0')
  await page.getByRole('button', { name: 'Submit request' }).click()
  await expect(page.getByRole('alert')).toContainText('Choose at least one target feed.')
  await expect(page.getByRole('alert')).toContainText('Justification is required.')
  await page.getByRole('checkbox', { name: 'dev', exact: true }).check()
  await page.getByLabel('Justification (required)').fill('Needed for the platform release')
  await page.getByRole('button', { name: 'Submit request' }).click()
  await expect(page).toHaveURL(/\/requests\/\d+$/)
  await expect(page.getByTestId('request-status')).toHaveText('needs_review')
  await expect(page.getByRole('row', { name: /hashicorp\/aws.*5\.60\.0.*pending/ })).toBeVisible()
  return new URL(page.url()).pathname
}

test('create request, approve as another user, status and package page update', async ({ page }) => {
  const requestPath = await bobRequests(page)
  await expect(page.getByRole('button', { name: /^Decide/ })).toHaveCount(0) // Bob approves nothing

  await signInAs(page, 'alice', '/approvals')
  const review = page.getByRole('button', { name: /^Review hashicorp\/aws 5\.60\.0/ })
  await review.click()
  const dialog = page.getByRole('dialog', { name: 'Decide hashicorp/aws 5.60.0' })
  await expect(dialog.getByLabel('Reason (required)')).toBeFocused()
  await expect(dialog.getByText('manual-review')).toBeVisible()
  await expect(dialog.getByText(/Verdict/)).toBeVisible()

  await dialog.getByRole('button', { name: 'Approve' }).click()
  await expect(dialog.getByRole('alert')).toHaveText('A reason is required.')
  await dialog.getByLabel('Reason (required)').fill('Reviewed, fine')
  await dialog.getByRole('button', { name: 'Approve' }).click()
  await expect(page.getByRole('status').filter({ hasText: 'approved' })).toHaveText('hashicorp/aws 5.60.0 approved.')
  await expect(review).toHaveCount(0)

  await page.goto(requestPath)
  await expect(page.getByTestId('request-status')).toHaveText('decided')
  await expect(page.getByRole('row', { name: /hashicorp\/aws.*5\.60\.0.*approved/ })).toBeVisible()
  await expect(page.getByRole('main')).toContainText('approve by Alice Example')

  await page.goto(AWS)
  await expect(page.getByRole('row', { name: /^5\.60\.0/ })).toContainText('dev: approved')
})

test('reject requires a reason and records it', async ({ page }) => {
  const requestPath = await bobRequests(page)
  await signInAs(page, 'alice', requestPath)
  await page.getByRole('button', { name: 'Decide hashicorp/aws 5.60.0' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByRole('button', { name: 'Reject' }).click()
  await expect(dialog.getByRole('alert')).toHaveText('A reason is required.')
  await dialog.getByLabel('Reason (required)').fill('Not needed any more')
  await dialog.getByRole('button', { name: 'Reject' }).click()
  await expect(page.getByRole('status').filter({ hasText: 'rejected' })).toHaveText('hashicorp/aws 5.60.0 rejected.')
  await expect(page.getByRole('row', { name: /5\.60\.0.*rejected/ })).toBeVisible()
  await expect(page.getByRole('main')).toContainText('reject by Alice Example on 2026-12-08: Not needed any more')
})

test('self-approval is hidden for the requester', async ({ page }) => {
  await signInAs(page, 'alice', '/requests/new?format=terraform&name=hashicorp%2Faws&version=5.60.0')
  await page.getByRole('checkbox', { name: 'dev', exact: true }).check()
  await page.getByLabel('Justification (required)').fill('My own request')
  await page.getByRole('button', { name: 'Submit request' }).click()
  await expect(page.getByRole('heading', { name: /Request #\d+/ })).toBeVisible()
  await expect(page.getByRole('button', { name: /^Decide/ })).toHaveCount(0)

  await page.getByRole('link', { name: 'Approvals' }).click()
  await expect(page.getByText('Your request: someone else must decide')).toBeVisible()
  await expect(page.getByRole('button', { name: /^Review hashicorp\/aws 5\.60\.0/ })).toHaveCount(0)
})

test('409 on concurrent decision refreshes the queue', async ({ page }) => {
  await signInAs(page, 'alice', '/approvals')
  const review = page.getByRole('button', { name: 'Review hashicorp/aws 5.82.0 in request 101' })
  await review.click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('Reason (required)').fill('Accept')
  // Someone else decides the same item between opening the dialog and submitting.
  await page.evaluate(() => (window as unknown as { __mock: { decideBehindBack(id: number): void } }).__mock.decideBehindBack(1010))
  await dialog.getByRole('button', { name: 'Approve' }).click()
  await expect(page.getByRole('status').filter({ hasText: 'already decided' })).toContainText('already decided by someone else')
  await expect(dialog).toHaveCount(0)
  await expect(review).toHaveCount(0)
})

test('decision dialog is keyboard operable: focus trap, Escape restores focus', async ({ page }) => {
  await signInAs(page, 'alice', '/approvals')
  const review = page.getByRole('button', { name: 'Review hashicorp/aws 5.82.0 in request 101' })
  await review.focus()
  await page.keyboard.press('Enter')
  const dialog = page.getByRole('dialog', { name: 'Decide hashicorp/aws 5.82.0' })
  await expect(dialog.getByLabel('Reason (required)')).toBeFocused()
  for (let i = 0; i < 8; i++) await page.keyboard.press('Tab')
  await expect(dialog.locator(':focus')).toHaveCount(1) // focus never leaves the dialog
  await page.keyboard.press('Escape')
  await expect(dialog).toHaveCount(0)
  await expect(review).toBeFocused()
})

test('promote an approved version into a feed that promotes_from its source', async ({ page }) => {
  await signInAs(page, 'alice', '/approvals')
  const promote = page.getByRole('button', { name: 'Promote hashicorp/aws 5.81.0 to prod' })
  await promote.click()
  await expect(page.getByRole('status').filter({ hasText: 'promoted' })).toHaveText('hashicorp/aws 5.81.0 promoted to prod.')
  await expect(promote).toHaveCount(0)
  await page.goto(AWS)
  await expect(page.getByRole('row', { name: /^5\.81\.0/ })).toContainText('prod: approved')
})

test('requests list filters by status, mine and feed', async ({ page }) => {
  await signInAs(page, 'alice', '/requests')
  await expect(page.getByRole('link', { name: '#101' })).toBeVisible()
  await page.getByLabel('Status').selectOption('decided')
  await expect(page.getByRole('link', { name: '#101' })).toHaveCount(0)
  await expect(page.getByRole('link', { name: '#90' })).toBeVisible()
  await page.getByLabel('Status').selectOption('')
  await page.getByLabel('Mine only').check()
  await expect(page.getByRole('link', { name: '#103' })).toBeVisible()
  await expect(page.getByRole('link', { name: '#101' })).toHaveCount(0)
  await page.getByLabel('Mine only').uncheck()
  await page.getByLabel('Feed').selectOption('prod')
  await expect(page.getByRole('link', { name: '#101' })).toBeVisible()
  await expect(page.getByRole('link', { name: '#102' })).toHaveCount(0)
})
