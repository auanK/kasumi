<script setup>
import { computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import ProfileWorkspace from './ProfileWorkspace.vue'

const route = useRoute()
const router = useRouter()
const profileName = computed(() => String(route.params.name || ''))
const activeTab = computed(() => String(route.params.tab || 'overview'))

function workspace(name, tab) {
  return { name: 'workspace', params: { name, tab } }
}
</script>

<template>
  <ProfileWorkspace
    :profile-name="profileName"
    :active-tab="activeTab"
    @select-tab="tab => router.replace(workspace(profileName, tab))"
    @switch-profile="name => router.push(workspace(name, activeTab))"
    @open-settings="name => router.replace(workspace(name, 'settings'))"
    @leave-workspace="router.replace('/')"
  />
</template>
