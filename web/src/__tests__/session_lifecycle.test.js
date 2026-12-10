import { expect, it, vi } from 'vitest'
import { initSessionLifecycle } from '../app/sessionLifecycle.js'
import { cachedInspection, readInspection } from '../entities/inspection/inspections.js'
import { useProfiles } from '../entities/profile/useProfiles.js'
import { useAuth } from '../entities/session/useAuth.js'
import { notifyUnauthorized, setCsrfToken } from '../shared/api/http.js'

it('discards profile data and cached inspections when HTTP reports an expired session', async () => {
  initSessionLifecycle()
  const { auth } = useAuth()
  const { profiles } = useProfiles()
  auth.authenticated = true
  profiles.value = [{ name: 'work' }]
  await readInspection('work', 'work/tree', () => ['report.txt'], { cacheable: true })
  expect(cachedInspection('work/tree').value).toEqual(['report.txt'])

  notifyUnauthorized()

  expect(auth.authenticated).toBe(false)
  expect(profiles.value).toEqual([])
  expect(cachedInspection('work/tree')).toBeNull()
})

it('keeps the session and CSRF token available to retry a failed sign-out', async () => {
  const { auth, logout } = useAuth()
  auth.authenticated = true
  setCsrfToken('test-csrf')
  const request = vi.spyOn(globalThis, 'fetch')
    .mockResolvedValueOnce(new Response(null, { status: 503 }))
    .mockResolvedValueOnce(new Response(null, { status: 200 }))
  try {
    await expect(logout()).rejects.toMatchObject({ status: 503 })
    expect(auth.authenticated).toBe(true)
    await logout()
    expect(request.mock.calls[1][1].headers['X-CSRF-Token']).toBe('test-csrf')
    expect(auth.authenticated).toBe(false)
  } finally {
    request.mockRestore()
    setCsrfToken('')
    auth.authenticated = false
  }
})
