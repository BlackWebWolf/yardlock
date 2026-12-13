import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import { App } from './App'
import { applyTheme, storedTheme } from './lib/theme'
import './styles.css'

applyTheme(storedTheme())

async function start() {
  if (import.meta.env.MODE === 'mock') {
    const { worker } = await import('./mocks/browser')
    const { decideBehindBack } = await import('./mocks/handlers')
    ;(window as unknown as { __mock: unknown }).__mock = { decideBehindBack }
    await worker.start({ onUnhandledRequest: 'bypass', quiet: true })
  }
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <BrowserRouter>
        <App />
      </BrowserRouter>
    </StrictMode>,
  )
}

void start()
