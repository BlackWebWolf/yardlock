import { startLogin } from '../api/session'

export function LoginPage() {
  return (
    <main className="login">
      <h1>Yardlock</h1>
      <p>Sign in to review and approve package versions.</p>
      <button type="button" onClick={startLogin}>
        Sign in
      </button>
    </main>
  )
}
