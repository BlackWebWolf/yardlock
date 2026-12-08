import { NavLink, Outlet } from 'react-router-dom'
import type { Principal } from '../api/client'
import { logout } from '../api/session'

const NAV = [
  { to: '/packages', label: 'Packages' },
  { to: '/requests', label: 'Requests' },
  { to: '/approvals', label: 'Approvals' },
  { to: '/dashboards', label: 'Dashboards' },
]

export function Layout({ user }: { user: Principal }) {
  return (
    <div className="shell">
      <a className="skip" href="#main">
        Skip to content
      </a>
      <header className="header">
        <strong>Yardlock</strong>
        <span className="spacer" />
        <span data-testid="current-user">{user.display ?? user.subject}</span>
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
        <Outlet />
      </main>
    </div>
  )
}
