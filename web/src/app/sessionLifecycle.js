import { invalidateInspections } from '../entities/inspection/inspections.js'
import { clearProfiles } from '../entities/profile/useProfiles.js'
import { endSession, onSessionEnded } from '../entities/session/useAuth.js'
import { onUnauthorized } from '../shared/api/http.js'

export function initSessionLifecycle() {
  onSessionEnded(() => {
    clearProfiles()
    invalidateInspections(undefined, { discard: true })
  })
  onUnauthorized(endSession)
}
