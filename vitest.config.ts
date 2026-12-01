import { defineConfig } from 'vitest/config';
import { resolve } from 'node:path';

export default defineConfig({
  resolve: {
    alias: {
      '@cryptgate/engine': resolve(__dirname, 'packages/engine/src/index.ts'),
    },
  },
  test: {
    environment: 'node',
    include: ['packages/engine/test/**/*.test.ts'],
    globals: false,
  },
});
