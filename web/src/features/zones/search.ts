import {
  paginationSearchDefaults,
  parsePaginationSearch,
  parseSortingSearch,
  searchChoice,
  searchText,
  type PaginationSearch,
} from '@/lib/routing/table-search'
export type DnsSearch = PaginationSearch & {
  zoneQ: string
  serverFilter: string
  kind: 'all' | 'native' | 'primary' | 'secondary'
  q: string
  type: string
  category: string
  state: 'all' | 'enabled' | 'disabled' | 'mixed'
  sort: string
  server?: string
  zone?: string
}
export const dnsSearchDefaults: DnsSearch = {
  ...paginationSearchDefaults,
  zoneQ: '',
  serverFilter: 'all',
  kind: 'all',
  q: '',
  type: 'all',
  category: 'all',
  state: 'all',
  sort: 'name,type',
}
export function parseDnsSearch(search: Record<string, unknown>): DnsSearch {
  return {
    ...parsePaginationSearch(search),
    zoneQ: searchText(search.zoneQ),
    serverFilter: searchText(search.serverFilter) || 'all',
    kind: searchChoice(
      search.kind,
      ['all', 'native', 'primary', 'secondary'] as const,
      'all',
    ),
    q: searchText(search.q),
    type: searchText(search.type) || 'all',
    category: searchText(search.category) || 'all',
    state: searchChoice(
      search.state,
      ['all', 'enabled', 'disabled', 'mixed'] as const,
      'all',
    ),
    sort: parseSortingSearch(search.sort, ['name', 'type', 'ttl'], 'name,type'),
    ...(searchText(search.server) ? { server: searchText(search.server) } : {}),
    ...(searchText(search.zone) ? { zone: searchText(search.zone) } : {}),
  }
}
