<script setup>
import { useRouter } from 'vue-router'
import SetupForm from '../../features/auth/SetupForm.vue'

const router = useRouter()
</script>

<template>
  <SetupForm @configured="router.replace({ name: 'login' })" />
</template>
