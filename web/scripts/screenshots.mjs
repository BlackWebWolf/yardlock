// Captures every page in light and dark at 1440x900 against the mock build.
// Usage: node scripts/screenshots.mjs <outDir> [baseURL]   (serve dist-mock first, e.g. on :4173)
// ONLY=login,users captures just the shots whose name starts with one of those prefixes.
import { mkdirSync } from 'node:fs'
import { chromium } from '@playwright/test'

const [outDir, base = 'http://localhost:4173'] = process.argv.slice(2)
if (!outDir) throw new Error('usage: screenshots.mjs <outDir> [baseURL]')
mkdirSync(outDir, { recursive: true })

const NOW = new Date('2026-12-08T12:00:00Z')
const preflightSettled = (p) => p.locator('[data-testid=preflight]:not([data-outcome=loading])').first().waitFor()
const SHOTS = [
  { name: 'login', user: null, path: '/' },
  { name: 'login-error', user: null, path: '/?login_error=no_groups' },
  { name: 'login-session-expired', user: null, path: '/?login_error=session_expired' },
  { name: 'packages', user: 'alice', path: '/packages' },
  { name: 'package-detail', user: 'alice', path: '/packages/terraform/hashicorp%2Faws' },
  { name: 'package-detail-oci', user: 'alice', path: '/packages/oci/docker.io%2Flibrary%2Fruby' },
  {
    name: 'package-scan-drawer',
    user: 'alice',
    path: '/packages/oci/docker.io%2Flibrary%2Fruby',
    act: async (p) => {
      await p.getByRole('button', { name: /^Scan details for 3\.4-slim/ }).click()
      await p.getByRole('dialog').getByRole('table').first().waitFor()
    },
  },
  { name: 'requests', user: 'alice', path: '/requests' },
  { name: 'request-new-from-client-link', user: 'bob', path: '/requests/new?feed=prod&format=npm&package=lodash&version=4.17.22', act: preflightSettled },
  { name: 'request-preflight-revoked', user: 'bob', path: '/requests/new?feed=dev&format=oci&package=docker.io%2Flibrary%2Fnode&version=14', act: preflightSettled },
  { name: 'request-preflight-approved', user: 'bob', path: '/requests/new?feed=prod&format=npm&package=lodash&version=4.17.21', act: preflightSettled },
  { name: 'request-preflight-rejected', user: 'bob', path: '/requests/new?feed=dev&format=terraform&package=hashicorp%2Frandom&version=3.6.3', act: preflightSettled },
  { name: 'request-preflight-expired', user: 'bob', path: '/requests/new?feed=dev&format=npm&package=%40types%2Fnode&version=22.9.0', act: preflightSettled },
  { name: 'request-preflight-unknown', user: 'bob', path: '/requests/new?feed=dev&format=oci&package=docker.io%2Flibrary%2Fruby&version=4.1.0-preview2-slim-trixie', act: preflightSettled },
  { name: 'request-preflight-requestable', user: 'bob', path: '/requests/new?feed=dev&format=terraform&package=hashicorp%2Faws&version=5.60.0', act: preflightSettled },
  { name: 'request-detail', user: 'alice', path: '/requests/101' },
  { name: 'request-detail-break-glass', user: 'alice', path: '/requests/104' },
  { name: 'request-detail-rejected', user: 'bob', path: '/requests/93' },
  { name: 'request-detail-partly-approved', user: 'bob', path: '/requests/94' },
  { name: 'request-detail-approved', user: 'carol', path: '/requests/91' },
  { name: 'approvals', user: 'alice', path: '/approvals' },
  {
    name: 'approvals-decision-dialog',
    user: 'alice',
    path: '/approvals',
    act: async (p) => {
      await p.getByRole('button', { name: 'Review hashicorp/aws 5.82.0 in request 101' }).click()
      await p.getByRole('dialog').getByLabel('Reason (required)').waitFor()
    },
  },
  {
    name: 'shortcut-sheet',
    user: 'alice',
    path: '/approvals',
    act: async (p) => {
      await p.getByRole('button', { name: /^Review / }).first().waitFor()
      await p.keyboard.press('?')
      await p.getByRole('dialog', { name: 'Keyboard shortcuts' }).waitFor()
    },
  },
  { name: 'dashboards', user: 'alice', path: '/dashboards' },
  { name: 'audit', user: 'sec', path: '/audit' },
  { name: 'account', user: 'alice', path: '/account' },
  { name: 'not-found', user: 'alice', path: '/nope' },
  {
    name: 'users-groups',
    user: 'eve',
    path: '/admin/users',
    act: async (p) => {
      await p.getByRole('button', { name: 'Show bob@example.com (google)' }).click()
      await p.getByRole('list', { name: 'Audit trail' }).waitFor()
    },
  },
  {
    name: 'users-groups-grant-dialog',
    user: 'eve',
    path: '/admin/users',
    act: async (p) => {
      await p.getByRole('button', { name: 'Grant access to newcomer@gmail.com' }).click()
      const d = p.getByRole('dialog')
      await d.getByRole('checkbox', { name: 'developers' }).check()
      await d.getByRole('checkbox', { name: 'dev-approvers' }).check()
      await d.getByLabel('Reason (required)').fill('New maintainer of the payments service')
    },
  },
  {
    name: 'users-groups-edit-dialog',
    user: 'eve',
    path: '/admin/users',
    act: async (p) => {
      await p.getByRole('button', { name: 'Show bob@example.com (google)' }).click()
      await p.getByRole('button', { name: 'Change groups' }).click()
      const d = p.getByRole('dialog')
      await d.getByRole('checkbox', { name: 'revokers' }).check()
      await d.getByRole('checkbox', { name: 'dev-approvers' }).uncheck()
      await d.getByLabel('Reason (required)').fill('Moved to the incident rota')
    },
  },
  {
    name: 'users-groups-admin-confirm',
    user: 'eve',
    path: '/admin/users',
    act: async (p) => {
      await p.getByRole('button', { name: 'Show bob@example.com (google)' }).click()
      await p.getByRole('button', { name: 'Change groups' }).click()
      const d = p.getByRole('dialog')
      await d.getByRole('checkbox', { name: 'admins' }).check()
      await d.getByLabel('Reason (required)').fill('Second administrator for holidays')
      await d.getByRole('button', { name: 'Save groups' }).click()
      await d.getByRole('button', { name: 'Grant admin' }).waitFor()
    },
  },
]
const only = (process.env.ONLY ?? '').split(',').filter(Boolean)

const browser = await chromium.launch()
try {
  for (const scheme of ['light', 'dark']) {
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, colorScheme: scheme, reducedMotion: 'reduce' })
    for (const s of SHOTS.filter((s) => only.length === 0 || only.some((o) => s.name.startsWith(o)))) {
      const page = await ctx.newPage()
      await page.clock.setFixedTime(NOW)
      await page.goto(base + '/')
      await page.evaluate((u) => (u ? sessionStorage.setItem('yardlock_mock_session', u) : sessionStorage.clear()), s.user)
      await page.goto(base + s.path)
      await page.waitForLoadState('networkidle')
      if (s.act) await s.act(page)
      await page.waitForTimeout(300)
      await page.screenshot({ path: `${outDir}/${s.name}-${scheme}.png` })
      await page.close()
    }
    await ctx.close()
  }
} finally {
  await browser.close()
}
