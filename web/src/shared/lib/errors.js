/**
 * Centralized API & validation error translation for Web UI (W-06).
 * Maps machine-readable backend `code` values and known backend error phrases
 * into user-friendly i18n messages + actionable next steps without CLI flags.
 */

const CODE_SPECS = {
  sync_interval_invalid: {
    key: 'errors.syncIntervalInvalid',
    hintKey: 'errors.hints.syncIntervalInvalid',
    field: 'sync_interval_seconds',
  },
  concurrency_invalid: {
    key: 'errors.concurrencyInvalid',
    hintKey: 'errors.hints.concurrencyInvalid',
    field: 'concurrency',
  },
  rclone_config_invalid: {
    key: 'errors.rcloneConfigInvalid',
    hintKey: 'errors.hints.rcloneConfigInvalid',
    field: 'rclone_config',
  },
  bandwidth_limit_invalid: {
    key: 'errors.bandwidthLimitInvalid',
    hintKey: 'errors.hints.bandwidthLimitInvalid',
    field: 'bandwidth_limit',
  },
  backend_unavailable: {
    key: 'errors.backendUnavailable',
    hintKey: 'errors.hints.backendUnavailable',
    field: 'remote_dir',
  },
  forbidden: {
    key: 'errors.forbidden',
    hintKey: 'errors.hints.forbidden',
    field: '',
  },
  profile_already_exists: {
    key: 'errors.profileAlreadyExists',
    hintKey: 'errors.hints.profileAlreadyExists',
    field: 'name',
  },
  profile_not_found: {
    key: 'errors.profileNotFound',
    hintKey: 'errors.hints.profileNotFound',
    field: '',
  },
  invalid_profile_name: {
    key: 'errors.invalidProfileName',
    hintKey: 'errors.hints.invalidProfileName',
    field: 'name',
  },
  invalid_path: {
    key: 'errors.invalidPath',
    hintKey: 'errors.hints.invalidPath',
    field: 'local_dir',
  },
  unrelated_local_dir: {
    key: 'errors.unrelatedLocalDir',
    hintKey: 'errors.hints.unrelatedLocalDir',
    field: 'local_dir',
  },
  invalid_bootstrap_token: {
    key: 'errors.invalidBootstrapToken',
    hintKey: 'errors.hints.invalidBootstrapToken',
    field: 'bootstrap_token',
  },
  duplicate_profile_paths: {
    key: 'errors.duplicateProfilePaths',
    hintKey: 'errors.hints.duplicateProfilePaths',
    field: 'local_dir',
  },
  empty_local_blocked: {
    key: 'errors.emptyLocalBlocked',
    hintKey: 'errors.hints.emptyLocalBlocked',
    field: '',
  },
  destination_overlap: {
    key: 'errors.destinationOverlap',
    hintKey: 'errors.hints.destinationOverlap',
    field: 'dst',
  },
  destination_not_empty: {
    key: 'errors.destinationNotEmpty',
    hintKey: 'errors.hints.destinationNotEmpty',
    field: 'dst',
  },
  destination_parent_missing: {
    key: 'errors.destinationParentMissing',
    hintKey: 'errors.hints.destinationParentMissing',
    field: 'dst',
  },
  destination_root: {
    key: 'errors.destinationRoot',
    hintKey: 'errors.hints.destinationRoot',
    field: 'dst',
  },
  destination_invalid: {
    key: 'errors.destinationInvalid',
    hintKey: 'errors.hints.destinationInvalid',
    field: 'dst',
  },
  unsupported_icon_format: {
    key: 'errors.unsupportedIconFormat',
    hintKey: 'errors.hints.unsupportedIconFormat',
    field: 'icon',
  },
  icon_too_large: {
    key: 'errors.iconTooLarge',
    hintKey: 'errors.hints.iconTooLarge',
    field: 'icon',
  },
  missing_icon_payload: {
    key: 'errors.missingIconPayload',
    hintKey: 'errors.hints.unsupportedIconFormat',
    field: 'icon',
  },
  icon_storage_failed: {
    key: 'errors.iconStorageFailed',
    hintKey: 'errors.hints.genericRetry',
    field: 'icon',
  },
  lock_busy: {
    key: 'files.profileBusy',
    hintKey: 'errors.hints.lockBusy',
    field: '',
  },
  remote_busy: {
    key: 'errors.remoteBusy',
    hintKey: 'errors.hints.remoteBusy',
    field: '',
  },
  insufficient_disk_space: {
    key: 'errors.insufficientDiskSpace',
    hintKey: 'errors.hints.insufficientDiskSpace',
    field: '',
  },
  invalid_credentials: {
    key: 'errors.invalidCredentials',
    hintKey: 'errors.hints.invalidCredentials',
    field: 'password',
  },
  invalid_credential: {
    key: 'errors.invalidCredentials',
    hintKey: 'errors.hints.invalidCredentials',
    field: 'password',
  },
  invalid_current_password: {
    key: 'errors.invalidCurrentPassword',
    hintKey: 'errors.hints.invalidCurrentPassword',
    field: 'currentPassword',
  },
  invalid_username: {
    key: 'errors.invalidUsername',
    hintKey: 'errors.hints.invalidUsername',
    field: 'username',
  },
  invalid_password: {
    key: 'errors.invalidPassword',
    hintKey: 'errors.hints.invalidPassword',
    field: 'password',
  },
  rate_limited: {
    key: 'auth.rateLimited',
    hintKey: 'errors.hints.rateLimited',
    field: '',
  },
  cancelled: {
    key: 'errors.operationCancelled',
    hintKey: '',
    field: '',
    isCancelled: true,
  },
  storage_failure: {
    key: 'errors.storageFailure',
    hintKey: 'errors.hints.storageFailure',
    field: 'remote_dir',
  },
  config_failure: {
    key: 'errors.configFailure',
    hintKey: 'errors.hints.genericRetry',
    field: '',
  },
  job_queue_busy: {
    key: 'errors.jobQueueBusy',
    hintKey: 'errors.hints.lockBusy',
    field: '',
  },
  job_not_found: {
    key: 'errors.jobNotFound',
    hintKey: 'errors.hints.genericRetry',
    field: '',
  },
  remote_path_not_found: {
    key: 'files.pathNotFound',
    hintKey: '',
    field: '',
  },
  snapshot_not_found: {
    key: 'files.snapshotUnavailable',
    hintKey: '',
    field: '',
  },
  local_path_not_found: {
    key: 'files.pathNotFound',
    hintKey: '',
    field: '',
  },
  sync_failed: {
    key: 'errors.syncFailed',
    hintKey: 'errors.hints.syncFailed',
    field: '',
  },
  gc_failed: {
    key: 'errors.gcFailed',
    hintKey: 'errors.hints.genericRetry',
    field: '',
  },
  fsck_failed: {
    key: 'errors.fsckFailed',
    hintKey: 'errors.hints.genericRetry',
    field: '',
  },
  repack_failed: {
    key: 'errors.repackFailed',
    hintKey: 'errors.hints.genericRetry',
    field: '',
  },
  recovery_failed: {
    key: 'errors.recoveryFailed',
    hintKey: 'errors.hints.genericRetry',
    field: '',
  },
  job_failed: {
    key: 'errors.jobFailed',
    hintKey: 'errors.hints.genericRetry',
    field: '',
  },
}

function inferCodeFromMessage(rawMessage, status) {
  const lower = String(rawMessage || '').toLowerCase()
  if (!lower) {
    if (status === 403) return 'forbidden'
    if (status === 409) return 'lock_busy'
    if (status === 429) return 'rate_limited'
    return ''
  }
  if (lower.includes('sync_interval_seconds')) return 'sync_interval_invalid'
  if (lower.includes('transfer_concurrency')) return 'concurrency_invalid'
  if (lower.includes('rclone_config') || lower.includes('rclone config')) return 'rclone_config_invalid'
  if (lower.includes('bandwidth_limit') || lower.includes('bandwidth')) return 'bandwidth_limit_invalid'
  if (lower.includes('backend_unavailable') || lower.includes('rclone is not available') || lower.includes('remote unavailable')) {
    return 'backend_unavailable'
  }
  if (lower === 'forbidden' || lower.includes('forbidden')) return 'forbidden'
  if (lower.includes('bootstrap token')) return 'invalid_bootstrap_token'
  if (lower.includes('unrelated local directory')) return 'unrelated_local_dir'
  if (lower.includes('path escapes') || lower.includes('synchronized root')) return 'invalid_path'
  if (lower.includes('profile already exists')) return 'profile_already_exists'
  if (lower.includes('profile not found')) return 'profile_not_found'
  if (lower.includes('local_dir overlaps') || lower.includes('duplicate profile paths')) {
    return 'duplicate_profile_paths'
  }
  if (lower.includes('restore destination') && lower.includes('overlap')) return 'destination_overlap'
  if (lower.includes('restore destination') && lower.includes('not empty')) return 'destination_not_empty'
  if (lower.includes('restore destination') && lower.includes('parent')) return 'destination_parent_missing'
  if (lower.includes('restore destination') && lower.includes('root')) return 'destination_root'
  if (lower.includes('restore destination') || lower.includes('destination must not be empty')) {
    return 'destination_invalid'
  }
  if (lower.includes('unsupported icon image format')) return 'unsupported_icon_format'
  if (lower.includes('icon exceeds') || lower.includes('512 kb')) return 'icon_too_large'
  if (lower.includes('fastcdc') && lower.includes('cancel')) return 'cancelled'
  if (lower.includes('cancelled') || lower.includes('canceled')) return 'cancelled'
  if (lower.includes('fastcdc')) return 'storage_failure'
  if (lower.includes('canonical path is not a safe regular file')) return 'canonical_is_directory'
  if (lower.includes('profile busy') || lower.includes('another job is running') || lower.includes('lock busy')) {
    return 'lock_busy'
  }
  if (lower.includes('empty local')) return 'empty_local_blocked'
  if (lower.includes('insufficient disk space') || lower.includes('no space left')) return 'insufficient_disk_space'
  if (lower.includes('invalid username')) return 'invalid_username'
  if (lower.includes('current password')) return 'invalid_current_password'
  if (lower.includes('invalid credential') || lower.includes('incorrect username or password') || lower.includes('decryption')) {
    return 'invalid_credentials'
  }
  if (lower.includes('rate limit') || status === 429) return 'rate_limited'
  if (lower.includes('failed to fetch') || lower.includes('networkerror') || lower.includes('network error')) {
    return 'network_error'
  }
  if (status === 403) return 'forbidden'
  if (status === 409) return 'lock_busy'
  return ''
}

function translateKey(t, key) {
  if (!key) return ''
  const result = t(key)
  return result === key ? '' : result
}

export function translateApiError(err, t, fallbackKey = 'errors.generic') {
  const isString = typeof err === 'string'
  const status = !isString ? (err?.status ?? 0) : 0
  const rawMessage = isString
    ? err
    : (err?.data?.error || err?.data?.detail || err?.body?.error || err?.message || err?.error || err?.detail || '')
  const explicitCode = !isString ? (err?.code || err?.data?.code || err?.body?.code || '') : ''
  const inferredCode = inferCodeFromMessage(rawMessage, status)
  const code = (!explicitCode || explicitCode === 'config_failure')
    ? (inferredCode || explicitCode)
    : explicitCode

  if (code === 'network_error') {
    const message = translateKey(t, 'errors.networkError') || translateKey(t, fallbackKey)
    return {
      code,
      message,
      hint: translateKey(t, 'errors.hints.networkError'),
      field: '',
      technical: rawMessage || 'network_error',
      isCancelled: false,
    }
  }

  if (code === 'canonical_is_directory') {
    const message = translateKey(t, 'conflicts.canonicalIsDirTitle') || translateKey(t, fallbackKey)
    return {
      code,
      message,
      hint: translateKey(t, 'conflicts.canonicalIsDirHint'),
      field: '',
      technical: rawMessage,
      isCancelled: false,
    }
  }

  const spec = CODE_SPECS[code]
  if (spec) {
    const message = translateKey(t, spec.key) || translateKey(t, fallbackKey)
    const hint = translateKey(t, spec.hintKey)
    return {
      code,
      message,
      hint,
      field: spec.field || '',
      technical: rawMessage && rawMessage !== message ? rawMessage : '',
      isCancelled: Boolean(spec.isCancelled),
    }
  }

  const fallback = translateKey(t, fallbackKey) || translateKey(t, 'errors.generic') || 'Erro inesperado.'
  return {
    code: explicitCode || '',
    message: fallback,
    hint: translateKey(t, 'errors.hints.genericRetry'),
    field: '',
    technical: rawMessage && rawMessage !== fallback ? rawMessage : '',
    isCancelled: false,
  }
}
