import { apiRequest, buildQuery, encodeSegment } from '../../shared/api/http.js'

export function startMaintenanceJob(profile, operation, payload = {}) {
  return apiRequest(
    `/v1/maintenance/${encodeSegment(profile)}/${encodeSegment(operation)}`,
    {
      method: 'POST',
      body: payload,
    }
  )
}

export function listJobs(profile = '', signal) {
  return apiRequest(`/v1/jobs${buildQuery({ profile: profile || undefined })}`, { signal })
}

export function fetchJob(jobId, signal) {
  return apiRequest(`/v1/jobs/${encodeSegment(jobId)}`, { signal })
}

export function cancelJob(jobId) {
  return apiRequest(`/v1/jobs/${encodeSegment(jobId)}/cancel`, {
    method: 'POST',
    body: {},
  })
}
