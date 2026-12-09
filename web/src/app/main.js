import { createApp } from 'vue'
import App from './App.vue'
import router from './router/index.js'
import { initSessionLifecycle } from './sessionLifecycle.js'

import { initTheme } from '../shared/preferences/useTheme.js'
import { initFolderColor } from '../shared/preferences/useFolderColor.js'

import './styles/tokens.css'
import './styles/base.css'
import './styles/layout.css'
import './styles/desktop.css'

initSessionLifecycle()
initTheme()
initFolderColor()
createApp(App).use(router).mount('#app')
