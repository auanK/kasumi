import { reactive } from 'vue'
import {
  changePassword as apiChangePassword,
  changeUsername as apiChangeUsername,
  fetchAuthStatus,
  login as apiLogin,
  logout as apiLogout,
  setupInitialPassword as apiSetupPassword,
} from './auth.js'

const state = reactive({
  loaded: false,
  configured: true,
  authenticated: false,
  loading: false,
  username: '',
})

let clearSessionData

export function onSessionEnded(handler) {
  clearSessionData = handler
}

export function endSession() {
  state.authenticated = false
  clearSessionData?.()
}

export async function refreshAuthStatus() {
  state.loading = true
  try {
    const info = await fetchAuthStatus()
    state.configured = Boolean(info?.configured)
    state.authenticated = Boolean(info?.authenticated)
    if (info?.username) state.username = info.username
    state.loaded = true
    return info
  } finally {
    state.loading = false
  }
}

export async function login(password, username = 'admin') {
  const res = await apiLogin(password, username)
  state.configured = true
  state.authenticated = Boolean(res?.authenticated)
  if (state.authenticated) state.username = username
  state.loaded = true
  return res
}

export async function logout() {
  try {
    await apiLogout()
  } finally {
    endSession()
  }
}

export async function setupInitialPassword(bootstrapToken, password, username) {
  const res = await apiSetupPassword(bootstrapToken, password, username)
  state.configured = Boolean(res?.configured ?? true)
  state.authenticated = false
  state.username = username || 'admin'
  state.loaded = true
  return res
}

export async function changeUsername(currentPassword, username) {
  const res = await apiChangeUsername(currentPassword, username)
  state.username = res?.username || username
  return res
}

export async function changePassword(currentPassword, password, username) {
  const res = await apiChangePassword(currentPassword, password, username)
  endSession()
  if (username) state.username = username
  return res
}

export function useAuth() {
  return {
    auth: state,
    refreshAuthStatus,
    login,
    logout,
    setupInitialPassword,
    changeUsername,
    changePassword,
  }
}
