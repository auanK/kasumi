export function validateSettings(form, t) {
  const fieldErrors = {}
  if (!form.local_dir.trim()) {
    fieldErrors.local_dir = t('errors.invalidPath')
  }
  if (!form.remote_dir.trim()) {
    fieldErrors.remote_dir = t('errors.backendUnavailable')
  }
  const interval = Number(form.sync_interval_seconds)
  if (!Number.isFinite(interval) || !Number.isInteger(interval) || interval < 0 || (interval > 0 && interval < 10) || interval > 86400) {
    fieldErrors.sync_interval_seconds = t('errors.syncIntervalInvalid')
  }
  if (form.transfer_concurrency !== '' && form.transfer_concurrency !== null) {
    const conc = Number(form.transfer_concurrency)
    if (!Number.isFinite(conc) || !Number.isInteger(conc) || conc < 1 || conc > 16) {
      fieldErrors.concurrency = t('errors.concurrencyInvalid')
    }
  }
  return fieldErrors
}

export function connectionOverridesPayload(form) {
  return {
    local_dir: form.local_dir.trim(),
    remote_dir: form.remote_dir.trim(),
    rclone_config: form.rclone_config.trim(),
    bandwidth_limit: form.bandwidth_limit.trim(),
  }
}
