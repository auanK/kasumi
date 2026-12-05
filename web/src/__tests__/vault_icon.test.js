import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'

const mocks = vi.hoisted(() => ({
  updateProfile: vi.fn(),
  listRcloneRemotes: vi.fn(),
  uploadProfileIcon: vi.fn(),
  deleteProfileIcon: vi.fn(),
}))

vi.mock('../entities/profile/profiles.js', () => ({
  deleteProfile: vi.fn(),
  deleteProfileIcon: mocks.deleteProfileIcon,
  listRcloneRemotes: mocks.listRcloneRemotes,
  testProfileConnection: vi.fn(),
  updateProfile: mocks.updateProfile,
  uploadProfileIcon: mocks.uploadProfileIcon,
}))

vi.mock('../entities/daemon/daemon.js', () => ({
  lockProfile: vi.fn(),
}))

vi.mock('../entities/profile/useProfileActivity.js', async () => {
  const { ref } = await import('vue')
  return {
    useProfileActivity: () => ({ blockedReason: ref('') }),
  }
})

import VaultIcon from '../entities/profile/ui/VaultIcon.vue'
import SettingsTab from '../widgets/profile-settings/SettingsTab.vue'

describe('VaultIcon customization', () => {
  afterEach(() => vi.clearAllMocks())

  it('renders Papirus presets, auto-detects default empty icon, and falls back from image error to Papirus folder', async () => {
    const presetWrapper = mount(VaultIcon, {
      props: { profile: 'work', icon: 'preset:shield', size: 'md' },
    })
    expect(presetWrapper.find('img.k-vault-icon-papirus').exists()).toBe(true)
    expect(presetWrapper.find('img').attributes('src')).not.toContain('/v1/profiles/')
    presetWrapper.unmount()

    const defaultPreset = mount(VaultIcon, {
      props: { profile: 'work', icon: 'preset:default', size: 'sm' },
    })
    expect(defaultPreset.find('img.k-vault-icon-papirus').exists()).toBe(true)
    const defaultSrc = defaultPreset.find('img').attributes('src')
    defaultPreset.unmount()

    const folderPreset = mount(VaultIcon, {
      props: { profile: 'work', icon: 'preset:folder', size: 'sm' },
    })
    expect(folderPreset.find('img.k-vault-icon-papirus').exists()).toBe(true)
    expect(folderPreset.find('img').attributes('src')).not.toBe(defaultSrc)
    folderPreset.unmount()

    const autoWrapper = mount(VaultIcon, {
      props: { profile: 'work studio', icon: '', size: 'sm' },
    })
    const img = autoWrapper.find('img')
    expect(img.exists()).toBe(true)
    expect(img.attributes('src')).toBe('/v1/profiles/work%20studio/icon?v=auto')
    await img.trigger('error')
    expect(autoWrapper.find('img.k-vault-icon-papirus').exists()).toBe(true)
    expect(autoWrapper.find('img').attributes('src')).toBe(defaultSrc)
    autoWrapper.unmount()

    const previewAutoWrapper = mount(VaultIcon, {
      props: { profile: 'work studio', icon: '', size: 'md', previewAuto: true },
    })
    expect(previewAutoWrapper.find('img').attributes('src')).toBe(
      '/v1/profiles/work%20studio/icon?v=auto&mode=auto',
    )
    previewAutoWrapper.unmount()

    const customWrapper = mount(VaultIcon, {
      props: { profile: 'work', icon: 'custom:0123456789abcdef', size: 'sm' },
    })
    expect(customWrapper.find('img').attributes('src')).toBe(
      '/v1/profiles/work/icon?v=custom%3A0123456789abcdef',
    )
    customWrapper.unmount()
  })

  it('opens VaultIconPickerModal from select or button without listing catalog in select, and saves chosen preset', async () => {
    mocks.listRcloneRemotes.mockResolvedValue({ remotes: [] })
    mocks.updateProfile.mockResolvedValue({})

    const wrapper = mount(SettingsTab, {
      props: {
        profile: {
          name: 'demo',
          local_dir: 'D:/demo',
          remote_dir: 'D:/remote',
          min_history_depth: 5,
          min_history_age_hours: 6,
          sync_interval_seconds: 300,
          watch_enabled: true,
          paused: false,
          icon: '',
        },
        daemonState: { locked: false },
      },
      global: { stubs: { Teleport: true } },
    })
    await flushPromises()

    const selectOptions = wrapper.findAll('#settings-icon option')
    expect(selectOptions.length).toBeLessThanOrEqual(4)
    expect(selectOptions.some((o) => o.attributes('value') === '__browse__')).toBe(true)

    await wrapper.get('#settings-icon').setValue('__browse__')
    await flushPromises()

    const picker = wrapper.findComponent({ name: 'VaultIconPickerModal' })
    expect(picker.props('open')).toBe(true)
    await wrapper.get('[data-preset="preset:folder-games"]').trigger('click')
    await flushPromises()

    expect(wrapper.get('#settings-icon').element.value).toBe('preset:folder-games')
    await wrapper.get('form').trigger('submit')
    await flushPromises()

    expect(mocks.updateProfile).toHaveBeenCalledWith(
      'demo',
      expect.objectContaining({ icon: 'preset:folder-games' }),
    )
    wrapper.unmount()
  })

  it('keeps saved custom icon option while previewing presets, syncs prop updates, and includes SVG MIME types', async () => {
    mocks.listRcloneRemotes.mockResolvedValue({ remotes: [] })
    const customHash = 'custom:0123456789abcdef'

    const wrapper = mount(SettingsTab, {
      props: {
        profile: {
          name: 'demo',
          local_dir: '/home/user/demo',
          remote_dir: 'remote:demo',
          min_history_depth: 5,
          min_history_age_hours: 6,
          sync_interval_seconds: 300,
          watch_enabled: true,
          paused: false,
          icon: customHash,
        },
        daemonState: { locked: false },
      },
      global: { stubs: { Teleport: true } },
    })
    await flushPromises()

    const select = wrapper.get('#settings-icon')
    expect(select.element.value).toBe(customHash)
    await select.setValue('__browse__')
    await flushPromises()
    await wrapper.get('[data-preset="preset:folder"]').trigger('click')
    await flushPromises()
    expect(select.element.value).toBe('preset:folder')
    expect(wrapper.find(`#settings-icon option[value="${customHash}"]`).exists()).toBe(true)

    await select.setValue('')
    expect(wrapper.get('.k-vault-icon img').attributes('src')).toBe(
      '/v1/profiles/demo/icon?v=auto&mode=auto',
    )

    const fileInput = wrapper.get('input[type="file"]')
    expect(fileInput.attributes('accept')).toContain('image/svg+xml')
    expect(fileInput.attributes('accept')).toContain('.svg')

    await wrapper.setProps({
      profile: {
        name: 'demo',
        local_dir: '/home/user/demo',
        remote_dir: 'remote:demo',
        min_history_depth: 5,
        min_history_age_hours: 6,
        sync_interval_seconds: 300,
        watch_enabled: true,
        paused: false,
        icon: 'preset:shield',
      },
    })
    await flushPromises()
    expect(wrapper.get('#settings-icon').element.value).toBe('preset:shield')
    wrapper.unmount()
  })
})
