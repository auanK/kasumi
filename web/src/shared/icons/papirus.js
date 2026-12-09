import manifest from '../assets/papirus/icons.manifest.json'

const rawPlacesSvg = import.meta.glob('../assets/papirus/places/*.svg', {
  query: '?raw',
  import: 'default',
  eager: true,
})

const rawMimetypesUrl = import.meta.glob('../assets/papirus/mimetypes/*.svg', {
  query: '?url',
  import: 'default',
  eager: true,
})

function buildLookup(globResult, prefixRegex) {
  const out = {}
  for (const [key, val] of Object.entries(globResult)) {
    const filename = key.replace(prefixRegex, '')
    out[filename] = val
  }
  return out
}

export const PAPIRUS_PLACE_RAW = Object.freeze(
  buildLookup(rawPlacesSvg, /^.*\/places\//),
)

export const PAPIRUS_MIMETYPE_URLS = Object.freeze(
  buildLookup(rawMimetypesUrl, /^.*\/mimetypes\//),
)

export const PAPIRUS_FOLDER_PALETTES = Object.freeze(
  manifest.folder_palettes || {},
)

export const PAPIRUS_FOLDER_COLORS = Object.freeze(
  Object.keys(PAPIRUS_FOLDER_PALETTES),
)

const COLOR_SET = new Set(PAPIRUS_FOLDER_COLORS)
const BASE_PALETTE = PAPIRUS_FOLDER_PALETTES.violet || null

const recolorCache = new Map()

function svgToDataUrl(svgText) {
  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svgText)}`
}

export function recolorPlaceSvg(filename, colorName = 'violet') {
  const raw = PAPIRUS_PLACE_RAW[filename]
  if (!raw) return ''
  const targetColor = COLOR_SET.has(colorName) ? colorName : 'violet'
  const cacheKey = `${filename}:${targetColor}`
  const cached = recolorCache.get(cacheKey)
  if (cached) return cached

  let output = raw
  const target = PAPIRUS_FOLDER_PALETTES[targetColor]
  if (BASE_PALETTE && target && targetColor !== 'violet') {
    const replacements = [
      [BASE_PALETTE.back, target.back],
      [BASE_PALETTE.front, target.front],
      [BASE_PALETTE.emblem, target.emblem],
    ]
    if (BASE_PALETTE.paper && target.paper && BASE_PALETTE.paper !== target.paper) {
      replacements.push([BASE_PALETTE.paper, target.paper])
    }
    const pattern = new RegExp(
      replacements.map(([src]) => src.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|'),
      'gi',
    )
    const map = new Map(replacements.map(([src, dst]) => [src.toLowerCase(), dst]))
    output = raw.replace(pattern, (matched) => map.get(matched.toLowerCase()) || matched)
  }

  const url = svgToDataUrl(output)
  recolorCache.set(cacheKey, url)
  return url
}

export const PAPIRUS_PLACE_URLS = Object.freeze(
  Object.fromEntries(
    Object.keys(PAPIRUS_PLACE_RAW).map((filename) => [filename, recolorPlaceSvg(filename, 'violet')]),
  ),
)

const CURATED_PRESET_TO_FILE = Object.freeze({
  default: 'folder.svg',
  vault: 'folder-locked.svg',
  folder: 'folder-open.svg',
  code: 'folder-code.svg',
  docs: 'folder-documents.svg',
  photos: 'folder-pictures.svg',
  music: 'folder-music.svg',
  archive: 'folder-tar.svg',
  shield: 'folder-private.svg',
})

const PLACE_CATALOG_ENTRIES = [
  // Curated themed places
  { value: 'preset:default', file: 'folder.svg', group: 'topics', labelKey: 'settings.iconDefault', keywords: 'folder default' },
  { value: 'preset:vault', file: 'folder-locked.svg', group: 'topics', labelKey: 'settings.iconVault', keywords: 'vault lock encrypted security' },
  { value: 'preset:shield', file: 'folder-private.svg', group: 'topics', labelKey: 'settings.iconShield', keywords: 'shield private secret' },
  { value: 'preset:folder', file: 'folder-open.svg', group: 'topics', labelKey: 'settings.iconFolder', keywords: 'folder open directory' },
  { value: 'preset:docs', file: 'folder-documents.svg', group: 'topics', labelKey: 'settings.iconDocs', keywords: 'documents docs files work' },
  { value: 'preset:code', file: 'folder-code.svg', group: 'topics', labelKey: 'settings.iconCode', keywords: 'code programming source dev' },
  { value: 'preset:photos', file: 'folder-pictures.svg', group: 'topics', labelKey: 'settings.iconPhotos', keywords: 'photos pictures images camera' },
  { value: 'preset:music', file: 'folder-music.svg', group: 'topics', labelKey: 'settings.iconMusic', keywords: 'music audio songs' },
  { value: 'preset:archive', file: 'folder-tar.svg', group: 'topics', labelKey: 'settings.iconArchive', keywords: 'archive backup compressed tar zip' },

  // Extended themed places
  { value: 'preset:folder-videos', file: 'folder-videos.svg', group: 'topics', label: 'Videos', keywords: 'videos movies media' },
  { value: 'preset:folder-downloads', file: 'folder-downloads.svg', group: 'topics', label: 'Downloads', keywords: 'downloads inbox' },
  { value: 'preset:folder-download', file: 'folder-download.svg', group: 'topics', label: 'Download', keywords: 'download arrow' },
  { value: 'preset:folder-games', file: 'folder-games.svg', group: 'topics', label: 'Games', keywords: 'games gaming controller' },
  { value: 'preset:folder-steam', file: 'folder-steam.svg', group: 'topics', label: 'Steam', keywords: 'steam games library' },
  { value: 'preset:folder-obsidian', file: 'folder-obsidian.svg', group: 'topics', label: 'Obsidian', keywords: 'obsidian notes knowledge' },
  { value: 'preset:folder-notes', file: 'folder-notes.svg', group: 'topics', label: 'Notes', keywords: 'notes memo journal' },
  { value: 'preset:folder-books', file: 'folder-books.svg', group: 'topics', label: 'Books', keywords: 'books ebooks reading library' },
  { value: 'preset:folder-projects', file: 'folder-projects.svg', group: 'topics', label: 'Projects', keywords: 'projects workspace' },
  { value: 'preset:folder-development', file: 'folder-development.svg', group: 'topics', label: 'Development', keywords: 'development dev build tools' },
  { value: 'preset:folder-git', file: 'folder-git.svg', group: 'topics', label: 'Git', keywords: 'git repository version control' },
  { value: 'preset:folder-github', file: 'folder-github.svg', group: 'topics', label: 'GitHub', keywords: 'github repo' },
  { value: 'preset:folder-gitlab', file: 'folder-gitlab.svg', group: 'topics', label: 'GitLab', keywords: 'gitlab repo' },
  { value: 'preset:folder-docker', file: 'folder-docker.svg', group: 'topics', label: 'Docker', keywords: 'docker containers devops' },
  { value: 'preset:folder-script', file: 'folder-script.svg', group: 'topics', label: 'Scripts', keywords: 'scripts terminal shell automation' },
  { value: 'preset:folder-templates', file: 'folder-templates.svg', group: 'topics', label: 'Templates', keywords: 'templates presets' },
  { value: 'preset:folder-cloud', file: 'folder-cloud.svg', group: 'topics', label: 'Cloud', keywords: 'cloud remote sync' },
  { value: 'preset:folder-google-drive', file: 'folder-google-drive.svg', group: 'topics', label: 'Google Drive', keywords: 'google drive gdrive cloud' },
  { value: 'preset:folder-onedrive', file: 'folder-onedrive.svg', group: 'topics', label: 'OneDrive', keywords: 'onedrive microsoft cloud' },
  { value: 'preset:folder-dropbox', file: 'folder-dropbox.svg', group: 'topics', label: 'Dropbox', keywords: 'dropbox cloud' },
  { value: 'preset:folder-nextcloud', file: 'folder-nextcloud.svg', group: 'topics', label: 'Nextcloud', keywords: 'nextcloud selfhosted cloud' },
  { value: 'preset:folder-sync', file: 'folder-sync.svg', group: 'topics', label: 'Sync', keywords: 'sync bidirectional mirror' },
  { value: 'preset:folder-syncthing', file: 'folder-syncthing.svg', group: 'topics', label: 'Syncthing', keywords: 'syncthing p2p sync' },
  { value: 'preset:folder-backup', file: 'folder-backup.svg', group: 'topics', label: 'Backup', keywords: 'backup restore snapshot' },
  { value: 'preset:folder-favorites', file: 'folder-favorites.svg', group: 'topics', label: 'Favorites', keywords: 'favorites star' },
  { value: 'preset:folder-important', file: 'folder-important.svg', group: 'topics', label: 'Important', keywords: 'important priority alert' },
  { value: 'preset:folder-unlocked', file: 'folder-unlocked.svg', group: 'topics', label: 'Unlocked', keywords: 'unlocked open vault' },
  { value: 'preset:folder-network', file: 'folder-network.svg', group: 'topics', label: 'Network', keywords: 'network lan smb share' },
  { value: 'preset:folder-remote', file: 'folder-remote.svg', group: 'topics', label: 'Remote', keywords: 'remote server nas' },
  { value: 'preset:folder-linux', file: 'folder-linux.svg', group: 'topics', label: 'Linux', keywords: 'linux tux system' },
  { value: 'preset:folder-android', file: 'folder-android.svg', group: 'topics', label: 'Android', keywords: 'android mobile phone' },
  { value: 'preset:folder-wine', file: 'folder-wine.svg', group: 'topics', label: 'Wine', keywords: 'wine windows compatibility' },
  { value: 'preset:folder-torrent', file: 'folder-torrent.svg', group: 'topics', label: 'Torrents', keywords: 'torrent downloads' },
  { value: 'preset:user-home', file: 'user-home.svg', group: 'topics', label: 'Home', keywords: 'home user profile' },
  { value: 'preset:user-desktop', file: 'user-desktop.svg', group: 'topics', label: 'Desktop', keywords: 'desktop screen' },

  // Color folder variants
  { value: 'preset:folder-violet', file: 'folder-violet.svg', group: 'colors', colorName: 'violet', label: 'Violet', keywords: 'violet purple kasumi' },
  { value: 'preset:folder-indigo', file: 'folder-indigo.svg', group: 'colors', colorName: 'indigo', label: 'Indigo', keywords: 'indigo purple' },
  { value: 'preset:folder-blue', file: 'folder-blue.svg', group: 'colors', colorName: 'blue', label: 'Blue', keywords: 'blue' },
  { value: 'preset:folder-cyan', file: 'folder-cyan.svg', group: 'colors', colorName: 'cyan', label: 'Cyan', keywords: 'cyan aqua' },
  { value: 'preset:folder-teal', file: 'folder-teal.svg', group: 'colors', colorName: 'teal', label: 'Teal', keywords: 'teal' },
  { value: 'preset:folder-green', file: 'folder-green.svg', group: 'colors', colorName: 'green', label: 'Green', keywords: 'green emerald' },
  { value: 'preset:folder-yellow', file: 'folder-yellow.svg', group: 'colors', colorName: 'yellow', label: 'Yellow', keywords: 'yellow gold' },
  { value: 'preset:folder-orange', file: 'folder-orange.svg', group: 'colors', colorName: 'orange', label: 'Orange', keywords: 'orange amber' },
  { value: 'preset:folder-red', file: 'folder-red.svg', group: 'colors', colorName: 'red', label: 'Red', keywords: 'red crimson' },
  { value: 'preset:folder-pink', file: 'folder-pink.svg', group: 'colors', colorName: 'pink', label: 'Pink', keywords: 'pink rose' },
  { value: 'preset:folder-magenta', file: 'folder-magenta.svg', group: 'colors', colorName: 'magenta', label: 'Magenta', keywords: 'magenta' },
  { value: 'preset:folder-grey', file: 'folder-grey.svg', group: 'colors', colorName: 'grey', label: 'Grey', keywords: 'grey gray' },
  { value: 'preset:folder-black', file: 'folder-black.svg', group: 'colors', colorName: 'black', label: 'Black', keywords: 'black dark' },
  { value: 'preset:folder-bluegrey', file: 'folder-bluegrey.svg', group: 'colors', colorName: 'bluegrey', label: 'Blue Grey', keywords: 'bluegrey slate' },
  { value: 'preset:folder-brown', file: 'folder-brown.svg', group: 'colors', colorName: 'brown', label: 'Brown', keywords: 'brown' },
  { value: 'preset:folder-nordic', file: 'folder-nordic.svg', group: 'colors', colorName: 'nordic', label: 'Nordic', keywords: 'nordic frost' },
  { value: 'preset:folder-yaru', file: 'folder-yaru.svg', group: 'colors', colorName: 'yaru', label: 'Yaru', keywords: 'yaru ubuntu aubergine' },
]

export const PAPIRUS_PLACES_CATALOG = Object.freeze(
  PLACE_CATALOG_ENTRIES.map((entry) => ({
    ...entry,
    slug: entry.value.slice('preset:'.length),
    url: PAPIRUS_PLACE_URLS[entry.file] || '',
  })),
)

export const PAPIRUS_CATALOG_BY_VALUE = Object.freeze(
  Object.fromEntries(PAPIRUS_PLACES_CATALOG.map((entry) => [entry.value, entry])),
)

function parsePresetParts(value) {
  const raw = typeof value === 'string' ? value.trim() : ''
  const slug = raw.startsWith('preset:') ? raw.slice('preset:'.length) : 'default'

  // Direct catalog match (system-following topic OR explicit plain color folder)
  const direct = PAPIRUS_CATALOG_BY_VALUE[`preset:${slug}`]
  if (direct) {
    return {
      baseValue: direct.value,
      file: direct.file,
      explicitColor: direct.colorName || '',
      entry: direct,
    }
  }

  // Color-prefixed user-* or folder-* presets (e.g. preset:folder-blue-games, preset:user-green-home)
  for (const color of PAPIRUS_FOLDER_COLORS) {
    const folderPrefix = `folder-${color}-`
    if (slug.startsWith(folderPrefix)) {
      const topicSlug = slug.slice(folderPrefix.length)
      const topicEntry =
        PAPIRUS_CATALOG_BY_VALUE[`preset:folder-${topicSlug}`] ||
        PAPIRUS_CATALOG_BY_VALUE[`preset:${topicSlug}`]
      const candidateFile = topicEntry?.file || `folder-${topicSlug}.svg`
      if (PAPIRUS_PLACE_RAW[candidateFile]) {
        return {
          baseValue: topicEntry?.value || `preset:folder-${topicSlug}`,
          file: candidateFile,
          explicitColor: color,
          entry: topicEntry || null,
        }
      }
    }
    const userPrefix = `user-${color}-`
    if (slug.startsWith(userPrefix)) {
      const topicSlug = slug.slice(userPrefix.length)
      const topicEntry = PAPIRUS_CATALOG_BY_VALUE[`preset:user-${topicSlug}`]
      const candidateFile = topicEntry?.file || `user-${topicSlug}.svg`
      if (PAPIRUS_PLACE_RAW[candidateFile]) {
        return {
          baseValue: topicEntry?.value || `preset:user-${topicSlug}`,
          file: candidateFile,
          explicitColor: color,
          entry: topicEntry || null,
        }
      }
    }
  }

  // Short name or exact file slug
  const curatedFile = CURATED_PRESET_TO_FILE[slug]
  if (curatedFile && PAPIRUS_PLACE_RAW[curatedFile]) {
    return { baseValue: `preset:${slug}`, file: curatedFile, explicitColor: '', entry: null }
  }
  if (PAPIRUS_PLACE_RAW[`${slug}.svg`]) {
    return { baseValue: `preset:${slug}`, file: `${slug}.svg`, explicitColor: '', entry: null }
  }
  return { baseValue: 'preset:default', file: 'folder.svg', explicitColor: '', entry: PAPIRUS_CATALOG_BY_VALUE['preset:default'] }
}

export function parsePresetColor(value) {
  return parsePresetParts(value).explicitColor
}

export function getBasePresetValue(value) {
  return parsePresetParts(value).baseValue
}

export function buildPresetValueForColor(basePresetValue, colorName = '') {
  const parts = parsePresetParts(basePresetValue)
  if (!colorName || colorName === 'system' || !COLOR_SET.has(colorName)) {
    return parts.baseValue
  }
  if (parts.entry?.group === 'colors') {
    return `preset:folder-${colorName}`
  }
  if (parts.baseValue === 'preset:default') {
    return `preset:folder-${colorName}`
  }
  if (parts.file.startsWith('user-')) {
    return `preset:user-${colorName}-${parts.file.slice('user-'.length, -4)}`
  }
  const folderSuffix = parts.file.startsWith('folder-')
    ? parts.file.slice('folder-'.length, -4)
    : parts.baseValue.slice('preset:'.length)
  return `preset:folder-${colorName}-${folderSuffix}`
}

export function getFolderSwatchUrl(colorName = 'violet') {
  return recolorPlaceSvg('folder.svg', colorName)
}

export function getPlaceIconForColor(entry, colorName = 'violet') {
  if (!entry) return ''
  if (entry.group === 'colors') {
    return recolorPlaceSvg('folder.svg', entry.colorName || 'violet')
  }
  return recolorPlaceSvg(entry.file, colorName)
}

export function formatFolderColorLabel(colorName, t) {
  if (!colorName) return ''
  const key = `settings.colorNames.${colorName}`
  const translated = t ? t(key) : key
  return translated && translated !== key ? translated : colorName
}

export function resolveVaultPresetLabel(value, t) {
  const parts = parsePresetParts(value)
  const baseLabel = parts.entry?.labelKey
    ? t(parts.entry.labelKey)
    : (parts.entry?.label || parts.baseValue.replace(/^preset:/, ''))
  if (parts.explicitColor && parts.entry?.group !== 'colors') {
    return `${baseLabel} (${formatFolderColorLabel(parts.explicitColor, t)})`
  }
  return baseLabel
}

export function resolveVaultPresetIcon(value, defaultColor = 'violet') {
  const parts = parsePresetParts(value)
  const effectiveColor = parts.explicitColor || (COLOR_SET.has(defaultColor) ? defaultColor : 'violet')
  if (parts.explicitColor && parts.entry?.group === 'colors') {
    return recolorPlaceSvg('folder.svg', parts.explicitColor)
  }
  return recolorPlaceSvg(parts.file, effectiveColor)
}

const EXT_TO_MIMETYPE = Object.freeze({
  pdf: 'application-pdf.svg',
  doc: 'application-msword.svg',
  docx: 'application-msword.svg',
  odt: 'application-msword.svg',
  xls: 'application-msexcel.svg',
  xlsx: 'application-msexcel.svg',
  ods: 'application-msexcel.svg',
  ppt: 'application-mspowerpoint.svg',
  pptx: 'application-mspowerpoint.svg',
  odp: 'application-mspowerpoint.svg',
  rtf: 'application-rtf.svg',
  epub: 'application-epub+zip.svg',
  md: 'text-markdown.svg',
  markdown: 'text-markdown.svg',
  csv: 'text-csv.svg',
  tsv: 'text-csv.svg',
  txt: 'text-plain.svg',
  log: 'text-plain.svg',
  ini: 'text-plain.svg',
  conf: 'text-plain.svg',
  cfg: 'text-plain.svg',
  env: 'text-plain.svg',
  lock: 'text-plain.svg',
  html: 'text-html.svg',
  htm: 'text-html.svg',
  css: 'text-css.svg',
  scss: 'text-css.svg',
  js: 'application-javascript.svg',
  mjs: 'application-javascript.svg',
  cjs: 'application-javascript.svg',
  jsx: 'application-javascript.svg',
  ts: 'application-javascript.svg',
  tsx: 'application-javascript.svg',
  json: 'application-json.svg',
  jsonl: 'application-json.svg',
  yaml: 'application-yaml.svg',
  yml: 'application-yaml.svg',
  toml: 'application-toml.svg',
  xml: 'text-xml.svg',
  sql: 'application-sql.svg',
  db: 'application-sql.svg',
  sqlite: 'application-sql.svg',
  c: 'text-x-csrc.svg',
  h: 'text-x-csrc.svg',
  cpp: 'text-x-c++src.svg',
  hpp: 'text-x-c++src.svg',
  cc: 'text-x-c++src.svg',
  cxx: 'text-x-c++src.svg',
  py: 'text-x-python.svg',
  rs: 'text-x-rust.svg',
  go: 'text-x-go.svg',
  java: 'application-java.svg',
  kt: 'application-java.svg',
  cmake: 'text-x-cmake.svg',
  vue: 'text-x-vue.svg',
  svelte: 'text-x-vue.svg',
  sh: 'application-x-shellscript.svg',
  bash: 'application-x-shellscript.svg',
  ps1: 'application-x-shellscript.svg',
  bat: 'application-x-shellscript.svg',
  cmd: 'application-x-shellscript.svg',
  diff: 'text-x-patch.svg',
  patch: 'text-x-patch.svg',
  svg: 'image-svg+xml.svg',
  '7z': 'application-7zip.svg',
  deb: 'application-vnd.debian.binary-package.svg',
  rpm: 'application-x-rpm.svg',
  pem: 'application-certificate.svg',
  crt: 'application-certificate.svg',
  ttf: 'font-x-generic.svg',
  otf: 'font-x-generic.svg',
  woff: 'font-x-generic.svg',
  woff2: 'font-x-generic.svg',
})

const CATEGORY_TO_MIMETYPE = Object.freeze({
  image: 'image-x-generic.svg',
  video: 'video-x-generic.svg',
  audio: 'audio-x-generic.svg',
  pdf: 'application-pdf.svg',
  code: 'text-x-c++src.svg',
  text: 'text-plain.svg',
  document: 'application-msword.svg',
  archive: 'application-zip.svg',
  executable: 'application-x-executable.svg',
  binary: 'application-octet-stream.svg',
})

function extractExt(rawName) {
  if (!rawName) return ''
  const base = String(rawName).split(/[\\/]/).at(-1).toLowerCase()
  const dot = base.lastIndexOf('.')
  if (dot <= 0 || dot === base.length - 1) return ''
  return base.slice(dot + 1)
}

export function resolvePapirusFileIcon({ category = 'binary', ext = '', name = '', open = false, folderColor = 'violet' } = {}) {
  if (category === 'directory') {
    return recolorPlaceSvg(open ? 'folder-open.svg' : 'folder.svg', folderColor)
  }

  const base = String(name || '').split(/[\\/]/).at(-1).toLowerCase()
  if (base === 'makefile' || base === 'cmakelists.txt') {
    return PAPIRUS_MIMETYPE_URLS[base === 'cmakelists.txt' ? 'text-x-cmake.svg' : 'text-x-makefile.svg'] || ''
  }
  if (base === 'readme' || base === 'readme.md' || base === 'readme.txt') {
    return PAPIRUS_MIMETYPE_URLS['text-x-readme.svg'] || ''
  }
  if (base === 'license' || base === 'license.md' || base === 'copying') {
    return PAPIRUS_MIMETYPE_URLS['text-x-copying.svg'] || ''
  }

  const normalizedExt = String(ext || extractExt(base)).toLowerCase()
  const extFile = EXT_TO_MIMETYPE[normalizedExt]
  if (extFile && PAPIRUS_MIMETYPE_URLS[extFile]) {
    return PAPIRUS_MIMETYPE_URLS[extFile]
  }

  const catFile = CATEGORY_TO_MIMETYPE[category] || CATEGORY_TO_MIMETYPE.binary
  return PAPIRUS_MIMETYPE_URLS[catFile] || PAPIRUS_MIMETYPE_URLS['application-octet-stream.svg'] || ''
}
