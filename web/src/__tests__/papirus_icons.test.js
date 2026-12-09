import fs from 'node:fs'
import crypto from 'node:crypto'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import {
  PAPIRUS_CATALOG_BY_VALUE,
  PAPIRUS_FOLDER_COLORS,
  PAPIRUS_MIMETYPE_URLS,
  PAPIRUS_PLACES_CATALOG,
  PAPIRUS_PLACE_URLS,
  buildPresetValueForColor,
  getFolderSwatchUrl,
  resolvePapirusFileIcon,
  resolveVaultPresetIcon,
  resolveVaultPresetLabel,
} from '../shared/icons/papirus.js'
import { folderColor, setFolderColor } from '../shared/preferences/useFolderColor.js'
import { t } from '../shared/i18n/index.js'
import VaultIconPickerModal from '../features/profile-icon/VaultIconPickerModal.vue'
import SystemDaemonTab from '../widgets/system-dialog/SystemDaemonTab.vue'
import FileFolderTree from '../widgets/file-explorer/FileFolderTree.vue'

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = path.resolve(TEST_DIR, '../../..')
const PAPIRUS_DIR = path.resolve(TEST_DIR, '../shared/assets/papirus')

describe('Papirus-Dark vendored icon manifest & registry', () => {
  it('verifies icons.manifest.json integrity, zero symlinks, and compact bundle budget', () => {
    const gitattributes = fs.readFileSync(path.join(REPO_ROOT, '.gitattributes'), 'utf8')
    expect(gitattributes).toContain('web/src/shared/assets/papirus/** text eol=lf')

    const manifestPath = path.join(PAPIRUS_DIR, 'icons.manifest.json')
    expect(fs.existsSync(manifestPath)).toBe(true)
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'))

    expect(manifest.license).toBe('GPL-3.0-only')
    expect(manifest.theme).toBe('Papirus-Dark')
    expect(manifest.count).toBeGreaterThanOrEqual(80)
    expect(manifest.total_bytes).toBeLessThan(350 * 1024)

    let total = 0
    for (const [rel, meta] of Object.entries(manifest.icons)) {
      const fullPath = path.join(PAPIRUS_DIR, rel)
      const stat = fs.lstatSync(fullPath)
      expect(stat.isSymbolicLink(), `${rel} must not be a symlink`).toBe(false)
      expect(stat.isFile()).toBe(true)
      const payload = Buffer.from(
        fs.readFileSync(fullPath, 'utf8').replace(/\r\n/g, '\n'),
        'utf8',
      )
      expect(payload.length).toBe(meta.bytes)
      const digest = crypto.createHash('sha256').update(payload).digest('hex')
      expect(digest).toBe(meta.sha256)
      total += payload.length
    }
    expect(total).toBe(manifest.total_bytes)
  })

  it('provides rich curated Papirus places presets matching backend slug rules', () => {
    expect(PAPIRUS_PLACES_CATALOG.length).toBeGreaterThanOrEqual(50)
    expect(Object.keys(PAPIRUS_PLACE_URLS).length).toBeGreaterThanOrEqual(50)
    expect(Object.keys(PAPIRUS_MIMETYPE_URLS).length).toBeGreaterThanOrEqual(35)

    for (const preset of [
      'preset:default',
      'preset:vault',
      'preset:folder',
      'preset:code',
      'preset:docs',
      'preset:photos',
      'preset:music',
      'preset:archive',
      'preset:shield',
    ]) {
      expect(PAPIRUS_CATALOG_BY_VALUE[preset]?.url).toBeTruthy()
    }

    for (const item of PAPIRUS_PLACES_CATALOG) {
      expect(item.value).toMatch(/^preset:[a-z0-9][a-z0-9_-]{0,63}$/)
      expect(item.url, `missing URL for ${item.value}`).toBeTruthy()
      expect(resolveVaultPresetIcon(item.value)).toBe(item.url)
    }

    expect(resolveVaultPresetIcon('preset:folder-violet')).not.toBe(
      resolveVaultPresetIcon('preset:folder-games'),
    )
    expect(resolveVaultPresetIcon('preset:folder-blue-games')).not.toBe(
      resolveVaultPresetIcon('preset:folder-games', 'violet'),
    )
    expect(resolveVaultPresetIcon('preset:folder-games', 'green')).not.toBe(
      resolveVaultPresetIcon('preset:folder-games', 'violet'),
    )
    expect(buildPresetValueForColor('preset:folder-games', 'blue')).toBe('preset:folder-blue-games')
    expect(buildPresetValueForColor('preset:folder-games', 'system')).toBe('preset:folder-games')
    expect(resolveVaultPresetLabel('preset:folder-blue-games', t)).toContain('Blue')
    expect(PAPIRUS_FOLDER_COLORS).toContain('violet')
    expect(PAPIRUS_FOLDER_COLORS).toContain('blue')
    expect(getFolderSwatchUrl('green')).toContain('data:image/svg+xml')
  })

  it('resolves distinct Papirus icons for directories, special names, and diverse file types', () => {
    const folderClosed = resolvePapirusFileIcon({ category: 'directory', open: false })
    const folderOpen = resolvePapirusFileIcon({ category: 'directory', open: true })
    const py = resolvePapirusFileIcon({ category: 'code', ext: 'py', name: 'app.py' })
    const cpp = resolvePapirusFileIcon({ category: 'code', ext: 'cpp', name: 'main.cpp' })
    const pdf = resolvePapirusFileIcon({ category: 'pdf', ext: 'pdf', name: 'spec.pdf' })
    const zip = resolvePapirusFileIcon({ category: 'archive', ext: 'zip', name: 'bundle.zip' })
    const cmake = resolvePapirusFileIcon({ category: 'text', ext: 'txt', name: 'CMakeLists.txt' })
    const readme = resolvePapirusFileIcon({ category: 'text', ext: 'md', name: 'README.md' })
    const fallback = resolvePapirusFileIcon({ category: 'binary', ext: 'dat', name: 'blob.dat' })

    expect(folderClosed).toBeTruthy()
    expect(folderOpen).toBeTruthy()
    expect(folderClosed).not.toBe(folderOpen)
    expect(py).not.toBe(cpp)
    expect(pdf).not.toBe(zip)
    expect(cmake).not.toBe(readme)
    expect(fallback).toBeTruthy()
  })

  it('renders Papirus folder icons in FileFolderTree and picks icons visually in VaultIconPickerModal', async () => {
    const tree = mount(FileFolderTree, {
      props: {
        current: 'sub',
        root: {
          path: '',
          name: '',
          directories: [{ path: 'sub', name: 'sub', directories: [] }],
        },
      },
    })
    expect(tree.findAll('img.k-ftype-papirus').length).toBe(2)
    tree.unmount()

    const picker = mount(VaultIconPickerModal, {
      props: { open: true, modelValue: 'preset:default' },
      global: { stubs: { Teleport: true } },
    })
    expect(picker.findAll('.k-icon-tile').length).toBe(PAPIRUS_PLACES_CATALOG.length)
    expect(picker.find('[data-testid="picker-current-selection"]').exists()).toBe(true)
    expect(picker.get('[data-preset="preset:default"] .k-icon-tile-check').exists()).toBe(true)

    await picker.find('input[type="search"]').setValue('games')
    const tiles = picker.findAll('.k-icon-tile')
    expect(tiles.length).toBeGreaterThanOrEqual(1)
    expect(tiles.some((btn) => btn.attributes('data-preset') === 'preset:folder-games')).toBe(true)

    await picker.get('[data-preset="preset:folder-games"]').trigger('click')
    expect(picker.emitted('select')?.[0]).toEqual(['preset:folder-games'])
    expect(picker.emitted('close')).toBeTruthy()

    await picker.get('[data-picker-color="blue"]').trigger('click')
    expect(picker.find('[data-preset="preset:folder-blue-games"]').exists()).toBe(true)
    await picker.get('[data-preset="preset:folder-blue-games"]').trigger('click')
    expect(picker.emitted('select')?.[1]).toEqual(['preset:folder-blue-games'])
    picker.unmount()

    const daemonTab = mount(SystemDaemonTab, {
      global: { stubs: { Teleport: true } },
    })
    expect(daemonTab.find('[data-testid="system-appearance-card"]').exists()).toBe(true)
    await daemonTab.get('[data-folder-color="teal"]').trigger('click')
    expect(folderColor.value).toBe('teal')
    expect(localStorage.getItem('kasumi.folderColor')).toBe('teal')
    setFolderColor('violet')
    daemonTab.unmount()
  })
})
