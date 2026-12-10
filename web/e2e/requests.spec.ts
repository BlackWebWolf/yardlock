import { expect, test, type Page } from '@playwright/test'

const NOW = new Date('2026-12-08T12:00:00Z')
const AWS = '/packages/terraform/hashicorp%2Faws'

/** The mock world lives in sessionStorage, so switching user = set the session value and reload. */
async function signInAs(page: Page, user: 'alice' | 'bob' | 'carol' | 'sec', path: string) {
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
  await expect(page.getByTestId('request-status')).toHaveText('in review')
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
  await expect(page.getByTestId('request-status')).toHaveText('approved')
  await expect(page.getByRole('row', { name: /hashicorp\/aws.*5\.60\.0.*approved/ })).toBeVisible()
  await expect(page.getByRole('main')).toContainText('Alice Example approved hashicorp/aws 5.60.0')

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
  const activity = page.getByRole('list', { name: 'Activity' })
  await expect(activity).toContainText('Alice Example rejected hashicorp/aws 5.60.0')
  await expect(activity).toContainText('Not needed any more')
})

test('self-approval is hidden for the requester', async ({ page }) => {
  await signInAs(page, 'alice', '/requests/new?format=terraform&package=hashicorp%2Faws&version=5.60.0')
  await page.getByRole('checkbox', { name: 'dev', exact: true }).check()
  await page.getByLabel('Justification (required)').fill('My own request')
  await page.getByRole('button', { name: 'Submit request' }).click()
  await expect(page.getByRole('heading', { name: /Request #\d+/ })).toBeVisible()
  await expect(page.getByRole('button', { name: /^Decide/ })).toHaveCount(0)

  await page.getByRole('link', { name: 'Approvals' }).click()
  // The server's queue leaves out the caller's own requests, so the row is not there at all.
  await expect(page.getByRole('button', { name: /^Review hashicorp\/aws 5\.82\.0/ })).toBeVisible()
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

test('requests list filters by stage, mine and feed', async ({ page }) => {
  await signInAs(page, 'alice', '/requests')
  await expect(page.getByRole('link', { name: '#101' })).toBeVisible()
  await page.getByLabel('Stage').selectOption('decided')
  await expect(page.getByRole('link', { name: '#101' })).toHaveCount(0)
  await expect(page.getByRole('link', { name: '#90' })).toBeVisible()
  await page.getByLabel('Stage').selectOption('')
  await page.getByLabel('Mine only').check()
  await expect(page.getByRole('link', { name: '#103' })).toBeVisible()
  await expect(page.getByRole('link', { name: '#101' })).toHaveCount(0)
  await page.getByLabel('Mine only').uncheck()
  await page.getByLabel('Feed').selectOption('prod')
  await expect(page.getByRole('link', { name: '#101' })).toBeVisible()
  await expect(page.getByRole('link', { name: '#102' })).toHaveCount(0)
})

const LOCK = JSON.stringify({
  lockfileVersion: 3,
  packages: {
    '': { name: 'app' },
    'node_modules/lodash': { version: '4.17.22', integrity: 'sha512-a' },
    'node_modules/@types/node': { version: '22.10.0' },
  },
})

test('upload a lock file, preview what the server found, submit it as a request', async ({ page }) => {
  await signInAs(page, 'bob', '/requests/new')
  await page.getByRole('radio', { name: 'Lock file' }).check()
  await page.getByLabel(/Lock file or manifest/).setInputFiles({
    name: 'package-lock.json',
    mimeType: 'application/json',
    buffer: Buffer.from(LOCK),
  })
  await expect(page.getByText('2 items found in package-lock.json.')).toBeVisible()
  const preview = page.getByRole('table', { name: 'Items to request' })
  await expect(preview.getByRole('row', { name: /npm lodash 4\.17\.22/ })).toBeVisible()
  await expect(preview.getByRole('row', { name: /npm @types\/node 22\.10\.0/ })).toBeVisible()
  await expect(page.getByRole('list', { name: 'Parser warnings' })).toContainText('no integrity hash recorded')

  await page.getByRole('checkbox', { name: 'dev', exact: true }).check()
  await page.getByLabel('Justification (required)').fill('Bump from the lock file')
  await page.getByRole('button', { name: 'Submit request' }).click()
  await expect(page).toHaveURL(/\/requests\/\d+$/)
  await expect(page.getByRole('row', { name: /lodash.*4\.17\.22.*pending/ })).toBeVisible()
  await expect(page.getByRole('row', { name: /@types\/node.*22\.10\.0.*pending/ })).toBeVisible()
})

test('an unsupported upload shows the server message and files nothing', async ({ page }) => {
  await signInAs(page, 'bob', '/requests/new')
  await page.getByRole('radio', { name: 'Lock file' }).check()
  await page.getByLabel(/Lock file or manifest/).setInputFiles({ name: 'notes.txt', mimeType: 'text/plain', buffer: Buffer.from('x') })
  await expect(page.getByRole('alert')).toContainText('unsupported file name')
  await expect(page.getByRole('table', { name: 'Items to request' })).toHaveCount(0)
})

test('break-glass: warning in the form, badge on the request and in the approver queue', async ({ page }) => {
  await signInAs(page, 'bob', '/requests/new?format=npm&package=lodash&version=4.17.22')
  await page.getByRole('checkbox', { name: 'Break-glass request' }).check()
  await expect(page.getByRole('note')).toContainText('Break-glass is for emergencies')
  await page.getByRole('checkbox', { name: /^prod/ }).check()
  await page.getByRole('button', { name: 'Submit request' }).click()
  await expect(page.getByRole('alert')).toContainText('Justification is required.')
  await page.getByLabel('Justification (required)').fill('INC-12 prod is down')
  await page.getByRole('button', { name: 'Submit request' }).click()
  await expect(page).toHaveURL(/\/requests\/\d+$/)
  const requestPath = new URL(page.url()).pathname
  await expect(page.getByRole('definition').filter({ hasText: 'break-glass' })).toBeVisible()

  await signInAs(page, 'alice', '/approvals')
  const id = requestPath.split('/').pop()
  const row = page.getByRole('row').filter({ has: page.getByRole('button', { name: new RegExp(`in request ${id}$`) }) })
  await expect(row.getByText('break-glass')).toBeVisible()
  await row.getByRole('button', { name: /^Review/ }).click()
  await expect(page.getByRole('dialog').getByText(/Emergency request/)).toContainText('INC-12 prod is down')
})

test('the approver queue and promotable list come from the dedicated endpoints', async ({ page }) => {
  const calls: string[] = []
  page.on('request', (r) => {
    const u = new URL(r.url())
    if (u.pathname.startsWith('/api/v1/')) calls.push(u.pathname)
  })
  await signInAs(page, 'alice', '/approvals')
  await expect(page.getByRole('button', { name: 'Review hashicorp/aws 5.82.0 in request 101' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Promote hashicorp/aws 5.81.0 to prod' })).toBeVisible()
  expect(calls).toContain('/api/v1/approvals/queue')
  expect(calls).toContain('/api/v1/approvals/promotable')
  expect(calls).not.toContain('/api/v1/requests')
})

test('an incident revoker revokes in any feed without approving anywhere', async ({ page }) => {
  await signInAs(page, 'sec', AWS)
  const revoke = page.getByRole('button', { name: 'Revoke version 5.79.0' }) // infra feed
  await revoke.click()
  const dialog = page.getByRole('dialog', { name: 'Revoke 5.79.0' })
  await dialog.getByLabel('Reason (required)').fill('Incident INC-42')
  await dialog.getByRole('button', { name: 'Revoke version' }).click()
  await expect(page.getByRole('status').filter({ hasText: 'revoked' })).toHaveText('Version 5.79.0 revoked.')
  await page.goto('/requests/101')
  await expect(page.getByRole('heading', { name: 'Request #101' })).toBeVisible()
  await expect(page.getByRole('button', { name: /^Decide/ })).toHaveCount(0)
})

test('approver queue is keyboard-first: j/k select, a opens approve, Ctrl+Enter decides', async ({ page }) => {
  await signInAs(page, 'alice', '/approvals')
  await expect(page.getByRole('button', { name: 'Review hashicorp/aws 5.82.0 in request 101' })).toBeVisible()
  await page.keyboard.press('j')
  await expect(page.getByRole('button', { name: /^Review lodash 4\.17\.22/ })).toBeFocused()
  await page.keyboard.press('k')
  await page.keyboard.press('a')
  const dialog = page.getByRole('dialog', { name: 'Decide hashicorp/aws 5.82.0' })
  await expect(dialog.getByLabel('Reason (required)')).toBeFocused()
  await dialog.getByRole('button', { name: '90 days' }).click()
  await expect(dialog.getByLabel(/Expiry override/)).toHaveValue('2027-03-08')
  await dialog.getByLabel('Reason (required)').fill('Accepted, fix tracked upstream')
  await page.keyboard.press('Control+Enter')
  await expect(page.getByRole('status').filter({ hasText: 'approved' })).toHaveText('hashicorp/aws 5.82.0 approved.')
})

test('a revoked version from a blocked client link: error card before any typing, submit disabled', async ({ page }) => {
  await signInAs(page, 'bob', '/requests/new?feed=dev&format=oci&package=docker.io%2Flibrary%2Fnode&version=14')
  const card = page.getByTestId('preflight')
  await expect(card).toHaveAttribute('data-outcome', 'danger')
  await expect(page.getByRole('region', { name: 'What happens if you submit' })).toMatchAriaSnapshot({ name: 'request-form-revoked.aria.yml' })
  const submit = page.getByRole('button', { name: 'Submit request' })
  await expect(submit).toBeDisabled()
  await expect(page.getByLabel('Justification (required)')).not.toBeFocused()

  // A version that is not revoked lifts the block.
  await page.getByLabel('Version(s)').fill('16')
  await expect(card).toHaveAttribute('data-outcome', 'neutral')
  await expect(card).toContainText('Not known to Yardlock yet')
  await expect(submit).toBeEnabled()
})

test('an approved version shows the pull command; a pending one links its request', async ({ page }) => {
  await signInAs(page, 'bob', '/requests/new?feed=prod&format=npm&package=lodash&version=4.17.21')
  const card = page.getByTestId('preflight')
  await expect(card).toHaveAttribute('data-outcome', 'ok')
  await expect(card.getByRole('list', { name: 'How to use it' })).toContainText('npm install lodash@4.17.21 --registry http://localhost:4173/prod/npm/')

  await page.getByLabel('Version(s)').fill('4.17.22')
  await expect(card).toHaveAttribute('data-outcome', 'neutral')
  await card.getByRole('link', { name: 'request #101' }).click()
  await expect(page.getByRole('heading', { name: 'Request #101' })).toBeVisible()
})

test('request detail shows the outcome, green only when approved', async ({ page }) => {
  await signInAs(page, 'bob', '/requests/93')
  await expect(page.getByRole('complementary', { name: 'Request details' })).toMatchAriaSnapshot({ name: 'request-rejected-details.aria.yml' })
  await expect(page.getByRole('region', { name: 'Scan evidence for hashicorp/random 3.6.3' })).toMatchAriaSnapshot({ name: 'request-rejected-evidence.aria.yml' })
  await expect(page.locator('main .tone-ok')).toHaveCount(0)

  await page.goto('/requests/94')
  await expect(page.getByTestId('request-status')).toHaveText('partly approved: 1 of 3')
  await page.goto('/requests')
  await expect(page.getByRole('row', { name: /#93/ })).toContainText('rejected')
  await expect(page.getByRole('row', { name: /#94/ })).toContainText('partly approved: 1 of 3')
  await expect(page.getByRole('row', { name: /#91/ })).toContainText('approved')
})
