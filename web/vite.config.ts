import { tanstackRouter } from '@tanstack/router-plugin/vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { defineConfig } from 'vite-plus'

const backendServer = process.env.IZENA_DEV_API_URL ?? 'http://127.0.0.1:8080'

export default defineConfig({
  fmt: {
    printWidth: 80,
    semi: false,
    singleQuote: true,
    trailingComma: 'all',
    sortPackageJson: false,
    sortTailwindcss: true,
    ignorePatterns: [
      'coverage/',
      'playwright-report/',
      'test-results/',
      'pnpm-lock.yaml',
      'src/lib/api/openapi.gen.ts',
      'src/routeTree.gen.ts',
    ],
  },
  lint: {
    plugins: ['typescript', 'react', 'oxc', 'unicorn'],
    categories: { correctness: 'error' },
    ignorePatterns: [
      'coverage/',
      'playwright-report/',
      'test-results/',
      'src/lib/api/openapi.gen.ts',
      'src/routeTree.gen.ts',
    ],
    overrides: [
      {
        files: ['src/{components,contexts,hooks,lib}/**/*.{ts,tsx}'],
        rules: {
          'no-restricted-imports': [
            'error',
            {
              patterns: [
                {
                  group: ['@/app/**', '@/routes/**', '@/features/**'],
                  message:
                    'Shared code must not depend on application composition, routes, or product features.',
                },
              ],
            },
          ],
        },
      },
      {
        files: ['src/features/**/*.{ts,tsx}'],
        rules: {
          'no-restricted-imports': [
            'error',
            {
              patterns: [
                {
                  group: ['@/app/**', '@/routes/**'],
                  message:
                    'Features expose pages and hooks to the application; they do not import composition or route modules.',
                },
              ],
            },
          ],
        },
      },
    ],
    options: { typeAware: true, typeCheck: true },
  },
  plugins: [
    tanstackRouter({ target: 'react', autoCodeSplitting: true }),
    tailwindcss(),
    react(),
  ],
  resolve: {
    tsconfigPaths: true,
  },
  server: {
    host: '127.0.0.1',
    proxy: {
      '/api': backendServer,
      '/.well-known': backendServer,
      // Match the OIDC token endpoint and its subpaths without intercepting
      // the browser-owned /tokens page.
      '^/token(?:/|$)': backendServer,
      '/keys': backendServer,
      '/userinfo': backendServer,
      '/logout': backendServer,
      '/callback': backendServer,
      '/approval': backendServer,
      '/static': backendServer,
      '/theme': backendServer,
      '/robots.txt': backendServer,
      '/auth': { target: backendServer, changeOrigin: false },
    },
  },
  test: {
    exclude: ['**/node_modules/**', '**/dist/**', '**/e2e/**'],
  },
  build: {
    outDir: '../internal/webassets/assets/build',
    emptyOutDir: true,
    rolldownOptions: {
      input: ['index.html', 'fonts.css'],
      output: {
        // The SPA and the server-rendered Dex pages share this URL.
        assetFileNames: ({ names }) =>
          names.includes('fonts.css')
            ? 'fonts.css'
            : 'assets/[name]-[hash][extname]',
      },
    },
  },
})
