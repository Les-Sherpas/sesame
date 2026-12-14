import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';

// `pnpm dev` proxies the API to the broker over the tailnet, so the broker sees the
// developer's own laptop identity, exactly as it sees the built UI's visitors.
const broker = process.env.SESAME_URL ?? 'https://sesame.nodes.sherpas.com';

export default defineConfig({
  // The broker mounts the UI at /ui/ (internal/ui.Prefix).
  base: '/ui/',
  plugins: [react(), tailwindcss()],
  build: {
    // The broker embeds this directory (internal/ui). emptyOutDir clears it on every
    // build; public/.gitkeep puts the tracked placeholder back.
    outDir: '../internal/ui/dist',
    emptyOutDir: true,
  },
  server: {
    proxy: { '/v1': { target: broker, changeOrigin: true } },
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.ts'],
    restoreMocks: true,
    unstubGlobals: true,
  },
});
