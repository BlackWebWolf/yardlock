import { NavLink, Outlet } from 'react-router-dom'
import type { Me } from '../api/client'
import { MeContext } from '../api/me'
import { logout } from '../api/session'

const NAV = [
  { to: '/packages', label: 'Packages' },
  { to: '/requests', label: 'Requests' },
  { to: '/approvals', label: 'Approvals' },
  { to: '/dashboards', label: 'Dashboards' },
]

export function Layout({ user }: { user: Me }) {
  return (
    <div className="shell">
      <a className="skip" href="#main">
        Skip to content
      </a>
      <header className="header">
        <strong>Yardlock</strong>
        <span className="spacer" />
        <span data-testid="current-user">{user.display ?? user.subject}</span>
        <NavLink to="/account">Account</NavLink>
        <button type="button" onClick={() => void logout()}>
          Log out
        </button>
      </header>
      <nav className="nav" aria-label="Main">
        <ul>
          {NAV.map((n) => (
            <li key={n.to}>
              <NavLink to={n.to}>{n.label}</NavLink>
            </li>
          ))}
        </ul>
      </nav>
      <main id="main" className="main" tabIndex={-1}>
        <MeContext.Provider value={user}>
          <Outlet />
        </MeContext.Provider>
      </main>
    </div>
  )
}
