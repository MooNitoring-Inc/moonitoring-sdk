import { defineConfig } from 'vitest/config'

/** The tests on Node. `vitest.workers.config.ts` runs the same files in the Workers runtime. */
export default defineConfig({
  test: {
    include: ['test/**/*.test.ts'],
    environment: 'node',
  },
})
