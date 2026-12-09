import { normalizeSearchText } from '../../shared/lib/format.js'

export const compareNames = new Intl.Collator(undefined, { numeric: true }).compare

export function parentFolder(path) {
  const slash = path.lastIndexOf('/')
  return slash > 0 ? path.slice(0, slash) : ''
}

export function indexFileTree(entries) {
  const folders = new Map([
    ['', { path: '', pathLower: '', name: '', nameLower: '', items: [], directories: [] }],
  ])
  const files = new Map()

  function addFolder(path) {
    if (folders.has(path)) return folders.get(path)
    const parent = addFolder(parentFolder(path))
    const name = path.slice(path.lastIndexOf('/') + 1)
    const folder = {
      path,
      pathLower: normalizeSearchText(path),
      name,
      nameLower: normalizeSearchText(name),
      kind: 'directory',
      items: [],
      directories: [],
    }
    folders.set(path, folder)
    parent.items.push(folder)
    parent.directories.push(folder)
    return folder
  }

  for (const entry of entries || []) {
    if (!entry.path) continue
    if (entry.type === 'directory') {
      addFolder(entry.path)
    } else {
      const folder = addFolder(parentFolder(entry.path))
      const name = entry.path.slice(entry.path.lastIndexOf('/') + 1)
      const file = {
        ...entry,
        name,
        nameLower: normalizeSearchText(name),
        pathLower: normalizeSearchText(entry.path),
        kind: 'file',
      }
      folder.items.push(file)
      files.set(file.path, file)
    }
  }

  const byName = (a, b) => compareNames(a.name, b.name)
  const kindOrder = (kind) => (kind === 'directory' ? 0 : 1)
  for (const { items, directories } of folders.values()) {
    directories.sort(byName)
    items.sort((a, b) => kindOrder(a.kind) - kindOrder(b.kind) || byName(a, b))
  }
  return { folders, files }
}

export function resolveAddressTarget(raw, { folders, files }, rootLabel) {
  let cleaned = String(raw || '').trim().replace(/\\+/g, '/').replace(/^\/+|\/+$/g, '')
  const rootNames = new Set(['root', rootLabel.toLowerCase()])
  const firstSlash = cleaned.indexOf('/')
  if (firstSlash === -1) {
    if (!cleaned || rootNames.has(cleaned.toLowerCase())) return { folder: '' }
  } else if (rootNames.has(cleaned.slice(0, firstSlash).toLowerCase())) {
    cleaned = cleaned.slice(firstSlash + 1).replace(/^\/+/, '')
    if (!cleaned) return { folder: '' }
  }

  if (folders.has(cleaned)) return { folder: cleaned }
  const lower = normalizeSearchText(cleaned)
  for (const [key, item] of folders.entries()) {
    if (item.pathLower === lower) return { folder: key }
  }
  if (files.has(cleaned)) return { folder: parentFolder(cleaned), select: cleaned }
  for (const [key, item] of files.entries()) {
    if (item.pathLower === lower) return { folder: parentFolder(key), select: key }
  }
  return null
}
