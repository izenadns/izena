import { defineConfig } from 'orval'

export default defineConfig({
  izena: {
    input: '../api/openapi.yaml',
    output: {
      // Separate modules let route-specific requests load with their pages.
      mode: 'tags',
      workspace: 'src/lib/api/openapi.gen',
      target: 'operations',
      clean: true,
      schemas: { mode: 'single', path: './models.ts' },
      client: 'react-query',
      httpClient: 'fetch',
      headers: true,
      baseUrl: { getBaseUrlFromSpecification: true },
      urlEncodeParameters: true,
      override: {
        enumGenerationType: 'union',
        query: { version: 5 },
        operations: {
          listAuditEvents: {
            query: { useInfinite: true, useInfiniteQueryParam: 'cursor' },
          },
        },
        fetch: { includeHttpResponseReturnType: false },
        mutator: { path: '../client.ts', name: 'apiFetch' },
      },
    },
  },
})
