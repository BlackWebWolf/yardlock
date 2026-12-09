import { useEffect, useState } from 'react'
import { Route, Routes } from 'react-router-dom'
import type { Me } from './api/client'
import { fetchCurrentUserPlaceholder } from './api/session'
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
import { Placeholder } from './pages/Placeholder'
import { AuditPage } from './pages/AuditPage'
import { ErrorState } from './components/ui/ErrorState'

type Auth = { state: 'loading' } | { state: 'anonymous' } | { state: 'error' } | { state: 'user'; user: Me }

export function App() {
  const [auth, setAuth] = useState<Auth>({ state: 'loading' })

  useEffect(() => {
    fetchCurrentUserPlaceholder().then(
      (user) => setAuth(user ? { state: 'user', user } : { state: 'anonymous' }),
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
  if (auth.state === 'anonymous') return <LoginPage />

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
        <Route path="account" element={<AccountPage />} />
        <Route path="*" element={<Placeholder title="Not found" />} />
      </Route>
    </Routes>
  )
}
