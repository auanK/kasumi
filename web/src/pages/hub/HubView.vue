<script setup>
import { useRoute, useRouter } from 'vue-router'
import ProfileHub from './ProfileHub.vue'

const route = useRoute()
const router = useRouter()

function openProfile(name, tab) {
  router.push({ name: 'workspace', params: { name, tab } })
}
</script>

<template>
  <ProfileHub
    :initial-profile="typeof route.query.profile === 'string' ? route.query.profile : ''"
    @open-profile="openProfile"
  />
</template>
