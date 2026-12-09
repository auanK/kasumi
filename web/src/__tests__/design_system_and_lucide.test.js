import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { mount } from '@vue/test-utils'
import { afterEach, describe, expect, it } from 'vitest'
import { ICON_SIZES, LUCIDE_ICONS, resolveIconSize } from '../shared/icons/lucide.js'
import { initTheme, setTheme, theme, toggleTheme } from '../shared/preferences/useTheme.js'
import { setLocale } from '../shared/i18n/index.js'
import UiIcon from '../shared/ui/UiIcon.vue'
import UiButton from '../shared/ui/UiButton.vue'
import UiField from '../shared/ui/UiField.vue'
import UiCard from '../shared/ui/UiCard.vue'
import UiBanner from '../shared/ui/UiBanner.vue'
import UiSkeleton from '../shared/ui/UiSkeleton.vue'
import StatusBadge from '../shared/ui/StatusBadge.vue'
import EmptyState from '../shared/ui/EmptyState.vue'
import BaseModal from '../shared/ui/BaseModal.vue'
import ErrorBanner from '../shared/ui/ErrorBanner.vue'
import ToastStack from '../shared/ui/ToastStack.vue'
import VaultIcon from '../entities/profile/ui/VaultIcon.vue'
import FileTypeIcon from '../shared/ui/FileTypeIcon.vue'

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url))
const WEB_SRC_DIR = path.resolve(TEST_DIR, '..')

function walkFiles(dir) {
  const out = []
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) {
      if (entry.name === '__tests__' || entry.name === 'node_modules') continue
      out.push(...walkFiles(full))
    } else if (entry.isFile()) {
      out.push(full)
    }
  }
  return out
}

afterEach(() => {
  setLocale('en')
  setTheme('dark')
  try {
    localStorage.removeItem('kasumi.theme')
  } catch {
  }
})

describe('Lucide icon registry and UiIcon primitive', () => {
  it('resolves standardized icon sizes (16/20/24 px)', () => {
    expect(ICON_SIZES).toEqual({ sm: 16, md: 20, lg: 24 })
    expect(resolveIconSize('sm')).toBe(16)
    expect(resolveIconSize('md')).toBe(20)
    expect(resolveIconSize('lg')).toBe(24)
    expect(resolveIconSize(20)).toBe(20)
    expect(resolveIconSize('unknown')).toBe(16)
  })

  it('mounts every registered Lucide icon cleanly at 16, 20, and 24 px', () => {
    const names = Object.keys(LUCIDE_ICONS)
    expect(names.length).toBeGreaterThan(50)

    for (const name of names) {
      const wrapper = mount(UiIcon, { props: { name, size: 'md' } })
      const svg = wrapper.find('svg')
      expect(svg.exists(), `expected <svg> for icon "${name}"`).toBe(true)
      expect(svg.attributes('width')).toBe('20')
      expect(svg.attributes('height')).toBe('20')
      expect(svg.attributes('stroke')).toBe('currentColor')
      expect(svg.attributes('aria-hidden')).toBe('true')
    }

    const lg = mount(UiIcon, {
      props: { name: 'vault', size: 'lg', label: 'Vault', spin: true },
    })
    const lgSvg = lg.find('svg')
    expect(lgSvg.attributes('width')).toBe('24')
    expect(lgSvg.attributes('height')).toBe('24')
    expect(lgSvg.attributes('role')).toBe('img')
    expect(lgSvg.attributes('aria-label')).toBe('Vault')
    expect(lgSvg.attributes('aria-hidden')).toBeUndefined()
    expect(lgSvg.classes()).toContain('k-icon--spin')
  })

  it('renders Papirus SVG images cleanly in VaultIcon and FileTypeIcon', () => {
    const folder = mount(FileTypeIcon, { props: { category: 'directory' } })
    const image = mount(FileTypeIcon, { props: { category: 'image', name: 'photos/cover.png' } })
    const code = mount(FileTypeIcon, { props: { category: 'code', name: 'src/app.vue', ext: 'vue' } })
    expect(folder.find('img.k-ftype-papirus').exists()).toBe(true)
    expect(image.find('img.k-ftype-papirus').exists()).toBe(true)
    expect(code.find('img.k-ftype-papirus').exists()).toBe(true)
    expect(folder.find('img').attributes('src')).not.toBe(code.find('img').attributes('src'))

    const preset = mount(VaultIcon, { props: { profile: 'work', icon: 'preset:code', size: 'sm' } })
    expect(preset.find('img.k-vault-icon-papirus').exists()).toBe(true)
    expect(preset.classes()).toContain('k-vault-icon--sm')

    const presetMd = mount(VaultIcon, { props: { profile: 'work', icon: 'preset:folder-games', size: 'md' } })
    expect(presetMd.find('img.k-vault-icon-papirus').attributes('data-preset')).toBe('preset:folder-games')
    expect(presetMd.classes()).toContain('k-vault-icon--md')
  })
})

describe('Design system UI primitives', () => {
  it('supports UiButton variants, sizes, icons, and loading state', () => {
    const btn = mount(UiButton, {
      props: { variant: 'primary', size: 'sm', icon: 'save', iconRight: 'arrow-right' },
      slots: { default: 'Save' },
    })
    expect(btn.classes()).toContain('k-btn')
    expect(btn.classes()).toContain('k-btn--primary')
    expect(btn.classes()).toContain('k-btn--compact')
    expect(btn.findAll('svg').length).toBe(2)

    const busyBtn = mount(UiButton, {
      props: { loading: true, icon: 'save' },
      slots: { default: 'Saving' },
    })
    expect(busyBtn.attributes('disabled')).toBeDefined()
    expect(busyBtn.attributes('aria-busy')).toBe('true')
    expect(busyBtn.find('.k-spinner').exists()).toBe(true)
  })

  it('renders UiField hints and swaps to validation errors', () => {
    const valid = mount(UiField, {
      props: { label: 'Remote', forId: 'remote-id', hint: 'Choose a remote', icon: 'cloud', required: true },
      slots: { default: '<input id="remote-id" class="k-input" />' },
    })
    expect(valid.classes()).not.toContain('k-field--invalid')
    expect(valid.find('.k-field-hint').text()).toBe('Choose a remote')
    expect(valid.find('.k-field-req').text()).toBe('*')
    expect(valid.find('svg').exists()).toBe(true)

    const invalid = mount(UiField, {
      props: { label: 'Remote', error: 'Invalid remote' },
      slots: { default: '<input class="k-input" />' },
    })
    expect(invalid.classes()).toContain('k-field--invalid')
    expect(invalid.find('[role="alert"]').text()).toContain('Invalid remote')
    expect(invalid.find('.k-field-hint').exists()).toBe(false)
  })

  it('renders UiCard, UiBanner, UiSkeleton, StatusBadge, EmptyState, BaseModal, ErrorBanner, and ToastStack', () => {
    const card = mount(UiCard, {
      props: { title: 'Profile', subtitle: 'Details', icon: 'settings', compact: true },
      slots: { 'header-actions': '<button class="k-btn">Edit</button>', default: 'Body' },
    })
    expect(card.text()).toContain('Profile')
    expect(card.text()).toContain('Details')
    expect(card.find('.k-card-body--compact').exists()).toBe(true)
    expect(card.find('svg').exists()).toBe(true)

    const banner = mount(UiBanner, {
      props: { tone: 'warn', title: 'Heads up' },
      slots: { default: 'Check settings' },
    })
    expect(banner.classes()).toContain('k-alert--warn')
    expect(banner.find('svg').exists()).toBe(true)

    const skeleton = mount(UiSkeleton, { props: { rows: 4, variant: 'card' } })
    expect(skeleton.findAll('.k-skeleton--card').length).toBe(4)

    const badge = mount(StatusBadge, { props: { state: 'ok', label: 'Ready' } })
    expect(badge.classes()).toContain('k-badge--ok')
    expect(badge.find('svg').exists()).toBe(true)

    const empty = mount(EmptyState, { props: { icon: 'search-x', title: 'Nothing here' } })
    expect(empty.find('svg').exists()).toBe(true)
    expect(empty.text()).toContain('Nothing here')

    const modal = mount(BaseModal, {
      props: { open: true, title: 'Confirm' },
      global: { stubs: { teleport: true } },
    })
    expect(modal.find('.k-close-btn svg').exists()).toBe(true)

    const errBanner = mount(ErrorBanner, {
      props: { error: { message: 'boom', detail: 'stack' } },
    })
    expect(errBanner.find('.k-alert--error').exists()).toBe(true)
    expect(errBanner.find('svg').exists()).toBe(true)

    const toasts = mount(ToastStack)
    expect(toasts.exists()).toBe(true)
  })
})

describe('Theme system and source styling hygiene', () => {
  it('switches dark/light theme and updates document root + storage', () => {
    initTheme()
    expect(theme.value).toBe('dark')
    expect(document.documentElement.dataset.theme).toBe('dark')

    toggleTheme()
    expect(theme.value).toBe('light')
    expect(document.documentElement.dataset.theme).toBe('light')
    expect(document.documentElement.style.colorScheme).toBe('light')
    expect(localStorage.getItem('kasumi.theme')).toBe('light')

    setTheme('invalid-theme')
    expect(theme.value).toBe('dark')
    expect(document.documentElement.dataset.theme).toBe('dark')
  })

  it('defines complete dark/light tokens and keeps components free of hardcoded colors or raw SVGs', () => {
    const tokensCss = fs.readFileSync(path.join(WEB_SRC_DIR, 'app', 'styles', 'tokens.css'), 'utf8')
    expect(tokensCss).toContain('[data-theme="dark"]')
    expect(tokensCss).toContain('[data-theme="light"]')
    for (const token of [
      '--k-space-1',
      '--k-space-8',
      '--k-radius-sm',
      '--k-radius-lg',
      '--k-font-xs',
      '--k-font-xl',
      '--k-shadow-md',
      '--k-focus-ring',
      '--k-duration-fast',
      '--k-duration-normal',
    ]) {
      expect(tokensCss).toContain(token)
    }

    const files = walkFiles(WEB_SRC_DIR)
    for (const file of files) {
      const rel = path.relative(WEB_SRC_DIR, file).replace(/\\/g, '/')
      const content = fs.readFileSync(file, 'utf8')

      if (rel.endsWith('.vue') || rel.endsWith('.js')) {
        expect(content, `unexpected inline <svg> in ${rel}`).not.toMatch(/<svg\b/i)
      }

      if (rel !== 'app/styles/tokens.css' && (rel.endsWith('.css') || rel.endsWith('.vue') || rel.endsWith('.js'))) {
        expect(content, `hardcoded hex color outside tokens.css in ${rel}`).not.toMatch(/#[0-9a-fA-F]{3,8}\b/)
        expect(content, `hardcoded rgba() outside tokens.css in ${rel}`).not.toMatch(/rgba\s*\(/i)
      }
    }
  })
})
