import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'

const mocks = vi.hoisted(() => ({
  fetchDiagnostics: vi.fn(),
  fetchWebConfig: vi.fn(),
  updateWebConfig: vi.fn(),
  reloadDaemonConfig: vi.fn(),
  setAutostart: vi.fn(),
  setTrayEnabled: vi.fn(),
  stopDaemon: vi.fn(),
  daemonState: null,
}))

vi.mock('../entities/profile/profiles.js', () => ({
  fetchDiagnostics: mocks.fetchDiagnostics,
}))

vi.mock('../entities/daemon/daemon.js', () => ({
  fetchWebConfig: mocks.fetchWebConfig,
  updateWebConfig: mocks.updateWebConfig,
  reloadDaemonConfig: mocks.reloadDaemonConfig,
  setAutostart: mocks.setAutostart,
  setTrayEnabled: mocks.setTrayEnabled,
  stopDaemon: mocks.stopDaemon,
}))

vi.mock('../entities/daemon/useDaemonStream.js', async () => {
  const { reactive: vueReactive } = await import('vue')
  mocks.daemonState = vueReactive({
    daemonStatus: {
      machine_name: 'Workstation-BR',
      kasumi_version: '0.1.0',
      uptime_seconds: 65,
      pid: 4321,
      web_port: 3137,
      secure_pages_locked: true,
      autostart: { supported: true, installed: false },
      tray: {
        supported: true,
        enabled: true,
        active: true,
        method: 'windows-shell-notify-icon',
        detail: 'Windows notification area',
      },
    },
    liveUptimeSeconds: 68,
    logs: [],
    daemonInstance: 'first',
    streamState: 'connected',
    refreshStatus: vi.fn(),
  })
  return {
    useDaemonStream: () => mocks.daemonState,
  }
})

import ServicePanel from '../pages/hub/ServicePanel.vue'
import SystemDaemonTab from '../widgets/system-dialog/SystemDaemonTab.vue'
import SystemDiagnosticsTab from '../widgets/system-dialog/SystemDiagnosticsTab.vue'

describe('Diagnostics report mapping and ServicePanel device info', () => {
  afterEach(() => vi.clearAllMocks())

  it('renders backend DiagnosticsReport fields accurately', async () => {
    mocks.fetchDiagnostics.mockResolvedValue({
      overall_ok: true,
      os_name: 'Windows 11',
      app_data_dir: 'C:/Users/demo/AppData/Roaming/kasumi',
      app_data_free_bytes: 1024 * 1024 * 1024,
      rclone: {
        found: true,
        version: 'v1.69.1',
        minimum_version: 'v1.60.0',
        meets_minimum: true,
      },
      profiles: [
        {
          profile: { name: 'Documents', key_storage: 'vault' },
          ignore_file_present: true,
          ignore_file_valid: true,
          healthy: true,
          detail: '',
          daemon_error: '',
        },
        {
          profile: { name: 'Broken', key_storage: 'file' },
          ignore_file_present: false,
          ignore_file_valid: true,
          healthy: false,
          detail: 'missing local folder',
          daemon_error: '',
        },
      ],
    })

    const wrapper = mount(SystemDiagnosticsTab)
    await flushPromises()

    const text = wrapper.text()
    expect(text).toContain('OK')
    expect(text).toContain('Windows 11')
    expect(text).toContain('v1.69.1')
    expect(text).toContain('Documents')
    expect(text).toContain('vault')
    expect(text).toContain('Broken')
    expect(text).toContain('missing local folder')
    wrapper.unmount()
  })

  it('shows device hostname, version, and live uptime in ServicePanel', () => {
    const wrapper = mount(ServicePanel)
    const text = wrapper.text()
    expect(text).toContain('Workstation-BR')
    expect(text).toContain('v0.1.0')
    expect(text).toContain('1m 08s')
    wrapper.unmount()
  })

  it('loads and saves Syncthing-style Web UI listener settings in SystemDaemonTab', async () => {
    mocks.fetchWebConfig.mockResolvedValue({
      bind: '127.0.0.1',
      port: 3137,
      active_port: 3137,
      allowed_hosts: [],
      skip_host_check: false,
    })
    mocks.updateWebConfig.mockResolvedValue({
      bind: '0.0.0.0',
      port: 3137,
      allowed_hosts: ['*.ts.net'],
      skip_host_check: false,
      restart_required: true,
    })

    const wrapper = mount(SystemDaemonTab, {
      global: { stubs: { Teleport: true } },
    })
    await flushPromises()

    expect(mocks.fetchWebConfig).toHaveBeenCalledTimes(1)
    const buttons = wrapper.findAll('button.k-seg-btn')
    await buttons[1].trigger('click')

    const textInputs = wrapper.findAll('input.k-input')
    await textInputs[1].setValue('*.ts.net')

    await wrapper.get('form').trigger('submit.prevent')
    await flushPromises()

    expect(mocks.updateWebConfig).toHaveBeenCalledWith({
      bind: '0.0.0.0',
      port: 3137,
      allowed_hosts: ['*.ts.net'],
      skip_host_check: false,
    })
    expect(wrapper.find('[role="status"]').exists()).toBe(true)
    wrapper.unmount()
  })

  it('blocks listener saves while offline and reloads the active daemon settings', async () => {
    const state = mocks.daemonState
    const firstStatus = state.daemonStatus
    let finishReload
    mocks.fetchWebConfig
      .mockResolvedValueOnce({ bind: '127.0.0.1', port: 3138, active_port: 3138 })
      .mockImplementationOnce(() => new Promise((resolve) => { finishReload = resolve }))
    const wrapper = mount(SystemDaemonTab)
    try {
      const port = wrapper.get('input[type="number"]')
      const save = wrapper.get('button[type="submit"]')
      await flushPromises()
      expect(port.element.value).toBe('3138')
      expect(wrapper.text()).toContain('4321')

      state.streamState = 'offline'
      await flushPromises()
      expect(wrapper.text()).not.toContain('4321')
      expect(wrapper.text()).not.toContain('1m 08s')
      expect(port.element.value).toBe('')
      expect(save.element.disabled).toBe(true)
      await wrapper.get('form').trigger('submit')
      expect(mocks.updateWebConfig).not.toHaveBeenCalled()

      state.daemonInstance = 'second'
      state.daemonStatus = { ...firstStatus, pid: 1234, web_port: 3140 }
      state.streamState = 'connected'
      await flushPromises()
      expect(save.element.disabled).toBe(true)
      expect(mocks.fetchWebConfig).toHaveBeenCalledTimes(2)
      finishReload({ bind: '127.0.0.1', port: 3140, active_port: 3140 })
      await flushPromises()
      expect(wrapper.text()).toContain('1234')
      expect(port.element.value).toBe('3140')
      expect(save.element.disabled).toBe(false)
    } finally {
      wrapper.unmount()
      state.daemonInstance = 'first'
      state.daemonStatus = firstStatus
      state.streamState = 'connected'
    }
  })

  it('renders System tray card enabled by default and toggles via setTrayEnabled', async () => {
    mocks.fetchWebConfig.mockResolvedValue({
      bind: '127.0.0.1',
      port: 3137,
      active_port: 3137,
      allowed_hosts: [],
      skip_host_check: false,
    })
    mocks.setTrayEnabled.mockResolvedValue({
      supported: true,
      enabled: false,
      active: false,
      method: 'windows-shell-notify-icon',
      detail: 'Windows notification area',
    })

    const wrapper = mount(SystemDaemonTab, {
      global: { stubs: { Teleport: true } },
    })
    try {
      await flushPromises()
      const card = wrapper.get('[data-testid="system-tray-card"]')
      expect(card.text()).toContain('Enabled')
      const toggle = wrapper.get('[data-testid="system-tray-toggle"]')
      expect(toggle.text()).toContain('Disable')

      await toggle.trigger('click')
      await flushPromises()

      expect(mocks.setTrayEnabled).toHaveBeenCalledWith(false)
      expect(mocks.daemonState.refreshStatus).toHaveBeenCalledTimes(1)
    } finally {
      wrapper.unmount()
    }
  })
})
