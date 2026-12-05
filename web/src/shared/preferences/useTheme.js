import { ref, watch } from 'vue'

const STORAGE_KEY = 'kasumi.theme'
const VALID_THEMES = new Set(['dark', 'light'])

function readSavedTheme() {
  try {
    const saved = localStorage.getItem(STORAGE_KEY)
    return VALID_THEMES.has(saved) ? saved : 'dark'
  } catch {
    return 'dark'
  }
}

function applyThemeToDom(value) {
  if (typeof document === 'undefined') return
  const resolved = VALID_THEMES.has(value) ? value : 'dark'
  document.documentElement.dataset.theme = resolved
  document.documentElement.style.colorScheme = resolved
}

export const theme = ref(readSavedTheme())
let initialized = false

export function initTheme() {
  applyThemeToDom(theme.value)
  if (!initialized) {
    initialized = true
    watch(theme, (next) => {
      applyThemeToDom(next)
      try {
        localStorage.setItem(STORAGE_KEY, next)
      } catch {
      }
    })
  }
  return theme.value
}

export function setTheme(next) {
  const resolved = VALID_THEMES.has(next) ? next : 'dark'
  theme.value = resolved
  applyThemeToDom(resolved)
  try {
    localStorage.setItem(STORAGE_KEY, resolved)
  } catch {
  }
  return resolved
}

export function toggleTheme() {
  return setTheme(theme.value === 'dark' ? 'light' : 'dark')
}

export function useTheme() {
  initTheme()
  return { theme, setTheme, toggleTheme }
}
