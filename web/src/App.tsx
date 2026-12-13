import { useEffect, useState } from 'react'
import { Route, Routes } from 'react-router-dom'
import type { Me } from './api/client'
import { fetchSession } from './api/session'
import { Layout } from './components/Layout'
import { LoginPage } from './pages/LoginPage'
import { PackagePage } from './pages/PackagePage'
import { PackagesPage } from './pages/PackagesPage'
import { DashboardsPage } from './pages/DashboardsPage'
import { ApprovalsPage } from './pages/ApprovalsPage'
import { RequestDetailPage } from './pages/RequestDetailPage'
import { RequestFormPage } from './pages/RequestFormPage'
import { RequestsPage } from './pages/RequestsPage'
import { AccountPage } from './pages/AccountPage'
import { TokensPage } from './pages/TokensPage'
import { Placeholder } from './pages/Placeholder'
import { AuditPage } from './pages/AuditPage'
import { ReportsPage } from './pages/ReportsPage'
import { UsersPage } from './pages/UsersPage'
import { ErrorState } from './components/ui/ErrorState'

type Auth = { state: 'loading' } | { state: 'anonymous'; expired: boolean } | { state: 'error' } | { state: 'user'; user: Me }

export function App() {
  const [auth, setAuth] = useState<Auth>({ state: 'loading' })

  useEffect(() => {
    fetchSession().then(
      (s) => setAuth(s.user ? { state: 'user', user: s.user } : { state: 'anonymous', expired: s.expired }),
      () => setAuth({ state: 'error' }),
    )
  }, [])

  if (auth.state === 'loading') return <p role="status" className="center-status">Loading…</p>
  if (auth.state === 'error')
    return (
      <div className="center-status">
        <ErrorState message="Could not reach the Yardlock API." />
      </div>
    )
  if (auth.state === 'anonymous') return <LoginPage expired={auth.expired} />

  return (
    <Routes>
      <Route element={<Layout user={auth.user} />}>
        <Route index element={<PackagesPage />} />
        <Route path="packages" element={<PackagesPage />} />
        <Route path="packages/:format/:name" element={<PackagePage />} />
        <Route path="requests/new" element={<RequestFormPage />} />
        <Route path="requests" element={<RequestsPage />} />
        <Route path="requests/:id" element={<RequestDetailPage />} />
        <Route path="approvals" element={<ApprovalsPage />} />
        <Route path="dashboards" element={<DashboardsPage />} />
        <Route path="audit" element={<AuditPage />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route path="account" element={<AccountPage />} />
        <Route path="account/tokens" element={<TokensPage />} />
        {auth.user.admin && <Route path="admin/users" element={<UsersPage />} />}
        <Route path="*" element={<Placeholder title="Not found" />} />
      </Route>
    </Routes>
  )
}
