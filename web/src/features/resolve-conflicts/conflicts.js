import { apiRequest, buildQuery, encodeSegment } from '../../shared/api/http.js'

export function listConflicts(profile, { signal } = {}) {
  return apiRequest(`/v1/conflicts/${encodeSegment(profile)}`, { signal })
}

export function fetchConflictDiff(profile, { path, artifact, signal }) {
  return apiRequest(`/v1/conflicts/${encodeSegment(profile)}/diff${buildQuery({ path, artifact })}`, { signal })
}

export function buildConflictDownloadUrl(profile, { path, artifact }) {
  return `/v1/conflicts/${encodeSegment(profile)}/download${buildQuery({ path, artifact })}`
}

export function resolveConflict(profile, { path, choice, artifact, dryRun = true }) {
  const body = { path, choice, dry_run: dryRun }
  if (artifact) body.artifact = artifact
  return apiRequest(`/v1/conflicts/${encodeSegment(profile)}/resolve`, {
    method: 'POST',
    body,
  })
}

const recoveryUrl = (profile) => `/v1/conflicts/${encodeSegment(profile)}/recovery`

export function listConflictRecovery(profile, signal) {
  return apiRequest(recoveryUrl(profile), { signal })
}

export function buildConflictRecoveryDownloadUrl(profile, path) {
  return `${recoveryUrl(profile)}/download${buildQuery({ path })}`
}

export function applyConflictRecovery(profile, path, action, name) {
  const body = action === 'restore' ? { path, name } : { path, confirm: true }
  return apiRequest(`${recoveryUrl(profile)}/${action}`, { method: 'POST', body })
}
