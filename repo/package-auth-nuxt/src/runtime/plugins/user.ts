import { useMoonitoringUser } from '../composables/useMoonitoringUser'
import { defineNuxtPlugin } from '#imports'

/** Asks the server who is signed in once, while the first page renders; the browser then reuses the answer. */
export default defineNuxtPlugin(async () => {
  const { user, refresh } = useMoonitoringUser()
  if (user.value === undefined) {
    try {
      await refresh()
    }
    catch {
      user.value = null
    }
  }
})
