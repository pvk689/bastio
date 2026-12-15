import './fonts.css'
import './components/arc/foundation.css'
import React from 'react'
import { createRoot } from 'react-dom/client'
import App from './App'
import { ToastProvider } from './components'
import './styles.css'

const THEME_KEY = 'bastio.admin.theme'

function initialTheme() {
  try {
    const stored = window.localStorage.getItem(THEME_KEY)
    if (stored === 'light' || stored === 'dark') return stored
  } catch {
    // Storage may be unavailable in locked-down browser profiles.
  }
  try {
    return window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'
  } catch {
    return 'dark'
  }
}

// Apply the theme before the first render so Arc tokens paint in the right
// color scheme. The bundle is same-origin, so this works under the CSP.
document.documentElement.dataset.theme = initialTheme()

createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <ToastProvider>
      <App />
    </ToastProvider>
  </React.StrictMode>,
)
