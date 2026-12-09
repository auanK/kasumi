import { expect, it } from 'vitest'
import { initSessionLifecycle } from '../app/sessionLifecycle.js'
import { cachedInspection, readInspection } from '../entities/inspection/inspections.js'
import { useProfiles } from '../entities/profile/useProfiles.js'
import { useAuth } from '../entities/session/useAuth.js'
import { notifyUnauthorized } from '../shared/api/http.js'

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
