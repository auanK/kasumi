import { apiRequest, encodeSegment } from '../../shared/api/http.js'

export function startPreviewJob(profile, signal) {
  return apiRequest(`/v1/profiles/${encodeSegment(profile)}/preview`, {
    method: 'POST',
    body: {},
    signal,
  })
}
