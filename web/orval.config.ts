import { defineConfig } from 'orval'

export default defineConfig({
  izena: {
    input: '../api/openapi.yaml',
    output: {
      target: 'src/lib/api/openapi.gen.ts',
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
        mutator: { path: 'src/lib/api/client.ts', name: 'apiFetch' },
      },
    },
  },
})
