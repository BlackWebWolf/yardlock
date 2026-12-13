import { expect, test } from '@playwright/test'

const routes = [
  '/packages',
  '/packages/terraform/hashicorp%2Faws',
  '/packages/oci/docker.io%2Flibrary%2Fnode',
  '/requests',
  '/requests/new',
  '/requests/94',
  '/approvals',
  '/dashboards',
  '/audit',
  '/account',
]

for (const path of routes) {
  test(`hard load ${path}`, async ({ page }) => {
    await page.goto('/')
    await page.evaluate(() => sessionStorage.setItem('yardlock_mock_session', 'alice'))
    const res = await page.goto(path)
    expect(res?.status()).toBe(200)
    expect(res?.headers()['content-type']).toContain('text/html')
    await expect(page.getByTestId('current-user')).toHaveText('Alice Example')
    await expect(page.getByRole('heading', { name: 'Not found' })).toHaveCount(0)
  })
}
