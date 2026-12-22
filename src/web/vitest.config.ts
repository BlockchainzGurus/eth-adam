import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    // I file in test/ sono spec Playwright e hanno un runner proprio:
    // non devono essere caricati da Vitest come test unitari.
    include: ['src/**/*.test.ts']
  }
});
