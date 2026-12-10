import { useEffect, useState } from 'react'
import { fetchPendingEmail, fetchProviders, startLogin } from '../api/session'
import type { AuthProvider } from '../api/users'
import googleG from '../assets/google-g.svg'
import { Icon } from '../components/ui/Icon'

/** Messages for the server's login_error codes (and session_expired from /api/v1/me). */
export const LOGIN_ERRORS: Record<string, { title: string; body: string }> = {
  domain_not_allowed: {
    title: 'This account is not allowed',
    body: 'This server does not accept this account. Choose another account and try again.',
  },
  email_not_verified: {
    title: 'Email address not verified',
    body: 'Your provider has not verified this email address, so Yardlock cannot match it to your access.',
  },
  no_groups: {
    title: 'No access yet',
    body: 'You signed in, but you are not in any Yardlock group. An administrator must grant access; then sign in again.',
  },
  rate_limited: { title: 'Too many sign-in attempts', body: 'Wait a minute, then try again.' },
  session_expired: { title: 'Your session ended', body: 'Sign in again to continue where you left off.' },
  idp_unavailable: { title: 'Sign-in provider unavailable', body: 'The provider did not respond. Try again in a minute.' },
  login_failed: { title: 'Sign-in did not complete', body: 'Try again. If it keeps failing, contact an administrator.' },
}

function takeLoginError(): string | null {
  const q = new URLSearchParams(window.location.search)
  const code = q.get('login_error')
  if (!code) return null
  q.delete('login_error')
  const s = q.toString()
  window.history.replaceState(null, '', window.location.pathname + (s ? `?${s}` : '') + window.location.hash)
  return LOGIN_ERRORS[code] ? code : 'login_failed'
}

function GoogleButton({ onClick }: { onClick: () => void }) {
  return (
    <button type="button" className="gsi-button" onClick={onClick}>
      <img src={googleG} alt="" width={20} height={20} />
      <span>Sign in with Google</span>
    </button>
  )
}

export function LoginPage({ expired = false }: { expired?: boolean }) {
  const [error] = useState(() => takeLoginError() ?? (expired ? 'session_expired' : null))
  const [providers, setProviders] = useState<AuthProvider[] | null>(null)
  const [loadFailed, setLoadFailed] = useState(false)
  const [pendingEmail, setPendingEmail] = useState<string | null>(null)

  useEffect(() => {
    fetchProviders().then(setProviders, () => setLoadFailed(true))
  }, [])

  useEffect(() => {
    if (error === 'no_groups') void fetchPendingEmail().then(setPendingEmail)
  }, [error])

  const msg = error ? LOGIN_ERRORS[error] : null
  return (
    <main className="login">
      <div className="login-panel">
        <section className="login-intro" aria-labelledby="login-h">
          <span className="brand-mark">
            <Icon name="lock" size={22} />
          </span>
          <h1 id="login-h">Yardlock</h1>
          <p className="login-tagline">The approval gateway for the packages and images your builds pull.</p>
          <ul className="login-points plain">
            <li>
              <Icon name="audit" size={16} /> Every npm, Terraform and OCI version is scanned and approved before use.
            </li>
            <li>
              <Icon name="approvals" size={16} /> Request a version, review it, promote it from sandbox to prod.
            </li>
          </ul>
        </section>
        <section className="card login-card" aria-labelledby="signin-h">
          <h2 id="signin-h">Sign in</h2>
          {msg && (
            <div className={error === 'session_expired' ? 'login-alert info' : 'login-alert'} role="alert" data-code={error}>
              <Icon name={error === 'session_expired' ? 'clock' : 'alert'} size={18} />
              <div>
                <strong>{msg.title}</strong>
                {error === 'no_groups' && pendingEmail ? (
                  <p data-testid="pending-email">
                    Signed in as <strong>{pendingEmail}</strong>. An administrator must grant access before you can use Yardlock; sign in again once they have.
                  </p>
                ) : (
                  <p>{msg.body}</p>
                )}
              </div>
            </div>
          )}
          {!providers && !loadFailed && (
            <p role="status" className="muted">
              Loading sign-in options…
            </p>
          )}
          {loadFailed && (
            <p role="alert" className="login-alert">
              <Icon name="alert" size={18} /> Could not load the sign-in options. Reload the page to try again.
            </p>
          )}
          {providers?.length === 0 && <p className="muted">Sign-in is not configured on this server.</p>}
          {providers && providers.length > 0 && (
            <div className="login-providers">
              {providers.map((p) =>
                p.kind === 'google' ? (
                  <GoogleButton key={p.id} onClick={() => startLogin(p.id)} />
                ) : (
                  <button key={p.id} type="button" className="btn btn-primary btn-lg login-sso" onClick={() => startLogin(p.id)}>
                    <Icon name="lock" />
                    Continue with {p.name}
                  </button>
                ),
              )}
            </div>
          )}
          <p className="hint">Your groups decide what you may do here; an administrator grants them.</p>
        </section>
      </div>
    </main>
  )
}
