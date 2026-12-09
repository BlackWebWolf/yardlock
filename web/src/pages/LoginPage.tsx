import { startLogin } from '../api/session'
import { Icon } from '../components/ui/Icon'

export function LoginPage() {
  return (
    <main className="login">
      <div className="card login-card">
        <span className="brand-mark">
          <Icon name="lock" size={22} />
        </span>
        <h1>Yardlock</h1>
        <p className="muted">Sign in to request, review and approve package versions.</p>
        <button type="button" className="btn btn-primary btn-lg" onClick={startLogin}>
          Sign in
        </button>
        <p className="hint">You will continue with your organisation&apos;s single sign-on.</p>
      </div>
    </main>
  )
}
