/// <reference types="vitest/config" />
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig(({ mode }) => ({
  plugins: [react()],
  // The MSW worker script ships only in the mock build used by e2e and dev:mock.
  publicDir: mode === 'mock' ? 'public-mock' : false,
  // SVGs ship as files served by the gateway, never as data: URIs.
  build: { outDir: mode === 'mock' ? 'dist-mock' : 'dist', emptyOutDir: true, assetsInlineLimit: (file) => (file.endsWith('.svg') ? false : undefined) },
  server: {
    proxy: {
      '/api': 'http://localhost:8080',
      '/auth': 'http://localhost:8080',
    },
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['src/test-setup.ts'],
    include: ['src/**/*.test.{ts,tsx}'],
  },
}))
