import { createConfigForNuxt } from '@nuxt/eslint-config'

export default createConfigForNuxt({
  features: {
    tooling: true,
    stylistic: { indent: 2, quotes: 'single', semi: false },
  },
})
  .append({
    ignores: [
      '**/.nuxt/**',
      '**/.output/**',
      '**/dist/**',
      '**/node_modules/**',
      'target/**',
      '.venv/**',
      'repo/package-auth-rs/**',
      'repo/package-auth-py/**',
      'pnpm-lock.yaml',
    ],
  })
