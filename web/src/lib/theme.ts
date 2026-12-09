import { useCallback, useState } from 'react'

export type ThemePref = 'system' | 'light' | 'dark'
const KEY = 'yardlock-theme'
const ORDER: ThemePref[] = ['system', 'light', 'dark']

export function storedTheme(): ThemePref {
  try {
    const v = localStorage.getItem(KEY)
    return v === 'light' || v === 'dark' ? v : 'system'
  } catch {
    return 'system'
  }
}

export function applyTheme(pref: ThemePref) {
  const root = document.documentElement
  if (pref === 'system') root.removeAttribute('data-theme')
  else root.setAttribute('data-theme', pref)
}

export function useTheme() {
  const [pref, setPref] = useState<ThemePref>(storedTheme)
  const cycle = useCallback(() => {
    setPref((p) => {
      const next = ORDER[(ORDER.indexOf(p) + 1) % ORDER.length]
      try {
        if (next === 'system') localStorage.removeItem(KEY)
        else localStorage.setItem(KEY, next)
      } catch {
        /* private mode: the choice lasts for this page only */
      }
      applyTheme(next)
      return next
    })
  }, [])
  return { pref, cycle }
}
