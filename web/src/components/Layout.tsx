import { useEffect, useRef, useState } from 'react'
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { approvalQueue, listFeeds, type Feed, type Me } from '../api/client'
import { MeContext } from '../api/me'
import { logout } from '../api/session'
import { ignoreHotkey, useHotkeys } from '../lib/hotkeys'
import { useTheme } from '../lib/theme'
import { Icon, type IconName } from './ui/Icon'
import { ShortcutSheet } from './ShortcutSheet'

/** Dispatched after a decision or promotion so the sidebar count refreshes. */
export const QUEUE_CHANGED = 'yardlock:queue-changed'

type NavItem = { to: string; label: string; icon: IconName }
const WORK: NavItem[] = [
  { to: '/requests', label: 'Requests', icon: 'inbox' },
  { to: '/approvals', label: 'Approvals', icon: 'approvals' },
  { to: '/packages', label: 'Packages', icon: 'package' },
]
const INSIGHT: NavItem[] = [
  { to: '/dashboards', label: 'Dashboards', icon: 'chart' },
  { to: '/audit', label: 'Audit', icon: 'audit' },
  { to: '/reports', label: 'Reports', icon: 'file' },
]
const ACCOUNT: NavItem = { to: '/account', label: 'Account', icon: 'user' }
const ADMIN: NavItem = { to: '/admin/users', label: 'Users & groups', icon: 'users' }

const GOTO: Record<string, string> = { r: '/requests', a: '/approvals', p: '/packages', d: '/dashboards', u: '/audit' }

/** Promotion chains, e.g. sandbox → staging → prod, plus standalone feeds. */
export function feedChains(feeds: Feed[]): Feed[][] {
  const names = new Set(feeds.map((f) => f.name))
  const roots = feeds.filter((f) => !f.promotes_from || !names.has(f.promotes_from))
  return roots.map((root) => {
    const chain = [root]
    for (let next = feeds.find((f) => f.promotes_from === root.name); next && !chain.includes(next); ) {
      chain.push(next)
      const cur: Feed = next
      next = feeds.find((f) => f.promotes_from === cur.name)
    }
    return chain
  })
}

const initials = (s: string) =>
  s
    .replace(/^[a-z]+:/, '')
    .split(/[\s@._-]+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase())
    .join('')

export function Layout({ user }: { user: Me }) {
  const { pathname } = useLocation()
  const navigate = useNavigate()
  const [feeds, setFeeds] = useState<Feed[]>([])
  const [queueCount, setQueueCount] = useState<number | null>(null)
  const [sheet, setSheet] = useState(false)
  const pendingG = useRef(0)
  const approver = user.approver_feeds.length > 0

  useEffect(() => {
    const ctl = new AbortController()
    listFeeds(ctl.signal).then(setFeeds, () => undefined)
    return () => ctl.abort()
  }, [])

  useEffect(() => {
    if (!approver) return
    const ctl = new AbortController()
    const refresh = () => approvalQueue(ctl.signal).then((q) => setQueueCount(q.length), () => undefined)
    void refresh()
    window.addEventListener(QUEUE_CHANGED, refresh)
    return () => {
      ctl.abort()
      window.removeEventListener(QUEUE_CHANGED, refresh)
    }
  }, [approver, pathname])

  useHotkeys({
    '?': () => setSheet(true),
    '/': () => {
      const search = document.getElementById('pkg-q')
      if (search) search.focus()
      else navigate('/packages')
    },
  })

  // "g then x" runs in the capture phase so page shortcuts on the same letter (a, r) never see the second key.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (ignoreHotkey(e)) return
      if (e.key === 'g') {
        pendingG.current = Date.now()
        return
      }
      const to = GOTO[e.key]
      if (!to || Date.now() - pendingG.current > 1200) return
      pendingG.current = 0
      e.preventDefault()
      navigate(to)
    }
    document.addEventListener('keydown', onKey, true)
    return () => document.removeEventListener('keydown', onKey, true)
  }, [navigate])

  const link = (n: NavItem, count?: number | null) => (
    <li key={n.to}>
      <NavLink to={n.to} title={n.label}>
        <Icon name={n.icon} />
        <span className="nav-label">{n.label}</span>
        {count ? (
          <>
            <span className="nav-count" aria-hidden="true">
              {count}
            </span>
            <span className="sr-only"> {count} waiting</span>
          </>
        ) : null}
      </NavLink>
    </li>
  )

  return (
    <div className="shell">
      <a className="skip" href="#main">
        Skip to content
      </a>
      <aside className="sidebar">
        <Link to="/" className="brand" aria-label="Yardlock home">
          <span className="brand-mark">
            <Icon name="lock" size={15} />
          </span>
          <span className="brand-name">Yardlock</span>
        </Link>
        <nav className="nav" aria-label="Main">
          <ul className="plain">
            {WORK.map((n) => link(n, n.to === '/approvals' ? queueCount : null))}
          </ul>
          <p className="nav-group" aria-hidden="true">
            Insight
          </p>
          <ul className="plain">{INSIGHT.map((n) => link(n))}</ul>
          <p className="nav-group" aria-hidden="true">
            You
          </p>
          <ul className="plain">{link(ACCOUNT)}</ul>
          {user.admin && (
            <>
              <p className="nav-group" aria-hidden="true">
                Admin
              </p>
              <ul className="plain">{link(ADMIN)}</ul>
            </>
          )}
        </nav>
        <p className="sidebar-foot hint">
          Press <kbd className="kbd">?</kbd> for shortcuts
        </p>
      </aside>

      <header className="topbar">
        <FeedContext feeds={feeds} mine={user.approver_feeds} />
        <span className="spacer" />
        <ThemeButton />
        <button type="button" className="btn btn-ghost btn-icon" aria-label="Keyboard shortcuts" title="Keyboard shortcuts (?)" onClick={() => setSheet(true)}>
          <Icon name="keyboard" />
        </button>
        <UserMenu user={user} />
      </header>

      <main id="main" className="main" tabIndex={-1}>
        <MeContext.Provider value={user}>
          <Outlet />
        </MeContext.Provider>
      </main>
      {sheet && <ShortcutSheet onClose={() => setSheet(false)} />}
    </div>
  )
}

function FeedContext({ feeds, mine }: { feeds: Feed[]; mine: string[] }) {
  if (feeds.length === 0) return <div className="feed-context" />
  return (
    <div className="feed-context" role="group" aria-label="Promotion path">
      <span className="label">Feeds</span>
      {feedChains(feeds).map((chain) => (
        <span key={chain[0].name} className="feed-chain">
          {chain.map((f, i) => (
            <span key={f.name} className="feed-chain">
              {i > 0 && <Icon name="chevronRight" size={12} />}
              <span className={mine.includes(f.name) ? 'tag feed-tag mine' : 'tag feed-tag'} title={mine.includes(f.name) ? 'You approve this feed' : undefined}>
                {f.name}
                {mine.includes(f.name) && <span className="sr-only"> (you approve)</span>}
              </span>
            </span>
          ))}
        </span>
      ))}
    </div>
  )
}

const THEME_LABEL = { system: 'System', light: 'Light', dark: 'Dark' } as const
const THEME_ICON = { system: 'monitor', light: 'sun', dark: 'moon' } as const

function ThemeButton() {
  const { pref, cycle } = useTheme()
  return (
    <button
      type="button"
      className="btn btn-ghost btn-icon"
      aria-label={`Colour theme: ${THEME_LABEL[pref]}`}
      title={`Theme: ${THEME_LABEL[pref]} (click to change)`}
      onClick={cycle}
    >
      <Icon name={THEME_ICON[pref]} />
    </button>
  )
}

function UserMenu({ user }: { user: Me }) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  const buttonRef = useRef<HTMLButtonElement>(null)
  const name = user.display ?? user.subject

  useEffect(() => {
    if (!open) return
    const onDown = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', onDown)
    return () => document.removeEventListener('mousedown', onDown)
  }, [open])

  return (
    // eslint-disable-next-line jsx-a11y/no-static-element-interactions -- Escape closes the disclosure
    <div
      className="menu"
      ref={ref}
      onKeyDown={(e) => {
        if (e.key === 'Escape' && open) {
          setOpen(false)
          buttonRef.current?.focus()
        }
      }}
    >
      <button ref={buttonRef} type="button" className="menu-button" aria-expanded={open} aria-controls="user-menu" onClick={() => setOpen((o) => !o)}>
        <span className="avatar" aria-hidden="true">
          {initials(name)}
        </span>
        <span data-testid="current-user">{name}</span>
        <Icon name="chevronDown" size={14} />
      </button>
      {open && (
        <div className="menu-panel" id="user-menu">
          <div className="menu-head">
            <p>
              <strong>{name}</strong>
            </p>
            <p className="muted small">{user.subject}</p>
          </div>
          <Link className="menu-item" to="/account" onClick={() => setOpen(false)}>
            <Icon name="user" /> Account and sessions
          </Link>
          <Link className="menu-item" to="/account/tokens" onClick={() => setOpen(false)}>
            <Icon name="key" /> API tokens
          </Link>
          <button type="button" className="menu-item" onClick={() => void logout()}>
            <Icon name="logout" /> Log out
          </button>
        </div>
      )}
    </div>
  )
}
