import {
  paginationSearchDefaults,
  parsePaginationSearch,
  parseSortingSearch,
  searchText,
  type PaginationSearch,
} from '@/lib/routing/table-search'
export type ServerSearch = PaginationSearch & {
  serverQ: string
  q: string
  kind: string
  sort: string
  server?: string
}
export const serverSearchDefaults: ServerSearch = {
  ...paginationSearchDefaults,
  serverQ: '',
  q: '',
  kind: 'all',
  sort: '',
}
export function parseServerSearch(
  search: Record<string, unknown>,
): ServerSearch {
  return {
    ...parsePaginationSearch(search),
    serverQ: searchText(search.serverQ),
    q: searchText(search.q),
    kind: searchText(search.kind) || 'all',
    sort: parseSortingSearch(
      search.sort,
      ['name', 'kind', 'serial', 'dnssec'],
      '',
    ),
    ...(searchText(search.server) ? { server: searchText(search.server) } : {}),
  }
}
