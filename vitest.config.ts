import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  resolve: {
    alias: {
      '@agentseal/core': fileURLToPath(
        new URL('./packages/core/src/index.ts', import.meta.url),
      ),
    },
  },
  test: {
    include: ['packages/*/test/**/*.test.ts'],
    testTimeout: 20_000,
    hookTimeout: 20_000,
    coverage: {
      provider: 'v8',
      include: [
        'packages/core/src/inventory/**/*.ts',
        'packages/core/src/text/unicode.ts',
        'packages/core/src/digest/*.ts',
      ],
      reporter: ['text'],
      thresholds: {
        'packages/core/src/inventory/**': {
          statements: 90,
          branches: 90,
          functions: 90,
          lines: 90,
        },
        'packages/core/src/text/unicode.ts': {
          statements: 90,
          branches: 90,
          functions: 90,
          lines: 90,
        },
        'packages/core/src/digest/*.ts': {
          statements: 90,
          branches: 90,
          functions: 90,
          lines: 90,
        },
      },
    },
  },
});
