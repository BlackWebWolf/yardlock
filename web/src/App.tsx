import { useEffect, useState } from 'react'
import { Route, Routes } from 'react-router-dom'
import type { Me } from './api/client'
import { fetchCurrentUserPlaceholder } from './api/session'
import { Layout } from './components/Layout'
import { LoginPage } from './pages/LoginPage'
import { PackagePage } from './pages/PackagePage'
import { PackagesPage } from './pages/PackagesPage'
import { DashboardsPage } from './pages/DashboardsPage'
import { Placeholder } from './pages/Placeholder'

type Auth = { state: 'loading' } | { state: 'anonymous' } | { state: 'error' } | { state: 'user'; user: Me }

export function App() {
  const [auth, setAuth] = useState<Auth>({ state: 'loading' })

  useEffect(() => {
    fetchCurrentUserPlaceholder().then(
      (user) => setAuth(user ? { state: 'user', user } : { state: 'anonymous' }),
      () => setAuth({ state: 'error' }),
    )
  }, [])

  if (auth.state === 'loading') return <p role="status">Loading…</p>
  if (auth.state === 'error') return <p role="alert">Could not reach the Yardlock API.</p>
  if (auth.state === 'anonymous') return <LoginPage />

  return (
    <Routes>
      <Route element={<Layout user={auth.user} />}>
        <Route index element={<PackagesPage />} />
        <Route path="packages" element={<PackagesPage />} />
        <Route path="packages/:format/:name" element={<PackagePage />} />
        <Route path="requests/new" element={<Placeholder title="Request a version" />} />
        <Route path="requests" element={<Placeholder title="Requests" />} />
        <Route path="approvals" element={<Placeholder title="Approvals" />} />
        <Route path="dashboards" element={<DashboardsPage />} />
        <Route path="*" element={<Placeholder title="Not found" />} />
      </Route>
    </Routes>
  )
}
