import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { server } from '../test-setup'
import { LOGIN_ERRORS, LoginPage } from './LoginPage'

describe('LoginPage', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    window.history.replaceState(null, '', '/')
  })

  it('says what Yardlock is and offers each configured provider', async () => {
    render(<LoginPage />)
    expect(screen.getByRole('heading', { name: 'Yardlock', level: 1 })).toBeInTheDocument()
    expect(screen.getByText(/approval gateway/i)).toBeInTheDocument()
    expect(await screen.findByRole('button', { name: 'Continue with Acme SSO' })).toBeInTheDocument()
    const google = screen.getByRole('button', { name: 'Sign in with Google' })
    const logo = within(google).getByRole('presentation', { hidden: true })
    expect(logo.getAttribute('src')).not.toMatch(/^https?:/)
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('hides the Google button when only the default provider is configured', async () => {
    server.use(http.get('*/auth/providers', () => HttpResponse.json({ providers: [{ id: 'default', name: 'Dev IdP', kind: 'oidc' }] })))
    render(<LoginPage />)
    expect(await screen.findByRole('button', { name: 'Continue with Dev IdP' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Sign in with Google' })).toBeNull()
  })

  it.each(Object.keys(LOGIN_ERRORS).filter((c) => c !== 'session_expired'))('maps login_error=%s to its message and clears it from the URL', async (code) => {
    window.history.replaceState(null, '', `/?login_error=${code}`)
    render(<LoginPage />)
    expect(screen.getByRole('alert')).toHaveTextContent(LOGIN_ERRORS[code].title)
    expect(window.location.search).toBe('')
    await screen.findByRole('button', { name: 'Sign in with Google' })
  })

  it('names the account that signed in without access, and nothing else', async () => {
    window.history.replaceState(null, '', '/?login_error=no_groups')
    render(<LoginPage />)
    expect(await screen.findByTestId('pending-email')).toHaveTextContent('Signed in as newcomer@gmail.com. An administrator must grant access')
  })

  it('falls back to the generic text when the server no longer knows the pending email', async () => {
    server.use(http.get('*/auth/pending', () => HttpResponse.json({ code: 'not_found', message: 'x' }, { status: 404 })))
    window.history.replaceState(null, '', '/?login_error=no_groups')
    render(<LoginPage />)
    await screen.findByRole('button', { name: 'Sign in with Google' })
    expect(screen.getByRole('alert')).toHaveTextContent('An administrator must grant access; then sign in again.')
    expect(screen.queryByTestId('pending-email')).toBeNull()
  })

  it('treats unknown codes as a generic failure and shows session expiry', () => {
    window.history.replaceState(null, '', '/?login_error=<script>')
    const { unmount } = render(<LoginPage />)
    expect(screen.getByRole('alert')).toHaveTextContent('Sign-in did not complete')
    unmount()
    render(<LoginPage expired />)
    expect(screen.getByRole('alert')).toHaveTextContent('Your session ended')
  })

  it('reports when the providers cannot be loaded', async () => {
    server.use(http.get('*/auth/providers', () => new HttpResponse(null, { status: 503 })))
    render(<LoginPage />)
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load the sign-in options')
  })

  it('starts the chosen provider with the keyboard', async () => {
    const assign = vi.fn()
    vi.stubGlobal('location', { ...window.location, pathname: '/requests/5', search: '', hash: '', assign })
    render(<LoginPage />)
    await screen.findByRole('button', { name: 'Sign in with Google' })
    await userEvent.tab()
    expect(screen.getByRole('button', { name: 'Continue with Acme SSO' })).toHaveFocus()
    await userEvent.tab()
    await userEvent.keyboard('{Enter}')
    expect(assign).toHaveBeenCalledWith('/auth/login?provider=google&return_to=%2Frequests%2F5')
  })
})
