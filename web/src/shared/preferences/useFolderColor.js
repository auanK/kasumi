import { ref, watch } from 'vue'
import manifest from '../assets/papirus/icons.manifest.json'

const STORAGE_KEY = 'kasumi.folderColor'
export const DEFAULT_FOLDER_COLOR = 'violet'
export const PAPIRUS_FOLDER_COLORS = Object.freeze(
  Object.keys(manifest.folder_palettes || { violet: {} }),
)

const VALID_COLORS = new Set(PAPIRUS_FOLDER_COLORS)

function readSavedColor() {
  try {
    const saved = localStorage.getItem(STORAGE_KEY)
    return VALID_COLORS.has(saved) ? saved : DEFAULT_FOLDER_COLOR
  } catch {
    return DEFAULT_FOLDER_COLOR
  }
}

export const folderColor = ref(readSavedColor())
let initialized = false

export function initFolderColor() {
  if (!initialized) {
    initialized = true
    watch(folderColor, (next) => {
      try {
        localStorage.setItem(STORAGE_KEY, next)
      } catch {
      }
    })
  }
  return folderColor.value
}

export function setFolderColor(next) {
  const resolved = VALID_COLORS.has(next) ? next : DEFAULT_FOLDER_COLOR
  folderColor.value = resolved
  try {
    localStorage.setItem(STORAGE_KEY, resolved)
  } catch {
  }
  return resolved
}

export function useFolderColor() {
  initFolderColor()
  return {
    folderColor,
    folderColors: PAPIRUS_FOLDER_COLORS,
    setFolderColor,
  }
}
