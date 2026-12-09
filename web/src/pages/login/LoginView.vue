<script setup>
import { useRouter } from 'vue-router'
import LoginForm from '../../features/auth/LoginForm.vue'

const router = useRouter()
</script>

<template>
  <LoginForm @authenticated="router.replace({ name: 'hub' })" />
</template>
