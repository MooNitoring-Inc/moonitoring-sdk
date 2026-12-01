<script setup lang="ts">
const { user, loggedIn, login, logout } = useMoonitoringUser()
</script>

<template>
  <main>
    <p v-if="loggedIn">
      {{ user?.name ?? user?.sub }}
      <button @click="logout()">
        Sign out
      </button>
    </p>
    <button
      v-else
      @click="login()"
    >
      Sign in with MooNitoring
    </button>
  </main>
</template>
