import { tanstackRouter } from '@tanstack/router-plugin/vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { defineConfig, type ProxyOptions } from 'vite-plus'

function devBackend(): ProxyOptions {
  const target = process.env.IZENA_DEV_API_URL ?? 'http://127.0.0.1:8080'
  const count = Number(process.env.IZENA_DEV_REPLICAS ?? 1)
  if (count <= 1) return { target, changeOrigin: false }

  const replicas = Array.from({ length: count }, (_, index) => {
    const url = new URL(target)
    url.port = String(Number(url.port || 80) + index)
    const name = `api-${String(index).padStart(String(count).length, '0')}`
    return { url, name }
  })
  let ready = replicas
  let next = 0
  let checkAfter = 0
  let checking: Promise<void> | undefined
  return {
    target,
    changeOrigin: false,
    // Allow the server's two-second readiness budget. Share in-flight
    // probes across routes and cache their results for one more second.
    async bypass() {
      if (!checking && Date.now() >= checkAfter) {
        checking = Promise.all(
          replicas.map(async ({ url }) => {
            try {
              const res = await fetch(new URL('/health/ready', url), {
                signal: AbortSignal.timeout(3000),
                redirect: 'error',
              })
              await res.body?.cancel()
              return res.ok
            } catch {
              return false
            }
          }),
        )
          .then((healthy) => {
            ready = replicas.filter((_, i) => healthy[i])
          })
          .finally(() => {
            checkAfter = Date.now() + 1000
            checking = undefined
          })
      }
      await checking
    },
    configure(proxy) {
      // These options belong to one request. Never resend it on failure.
      proxy.before('web', 'stream', (_req, res, options) => {
        if (!ready.length) {
          res.writeHead(503).end('No Izena replica is ready')
          return true
        }
        const replica = ready[next++ % ready.length]!
        options.target = replica.url
        res.setHeader('X-Izena-Dev-Replica', replica.name)
        return false
      })
    },
  }
}

const backendServer = devBackend()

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
      // Preserve the browser origin and Host for login redirects and CSRF checks.
      '^/(?:api|auth|health|healthz|readyz|debug|metrics|token|logout|keys|userinfo|device|callback|approval|static|theme|[.]well-known)(?:/|[?]|$)':
        backendServer,
      '^/robots[.]txt(?:[?]|$)': backendServer,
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
