import {
  paginationSearchDefaults,
  parsePaginationSearch,
  searchChoice,
  searchText,
  type PaginationSearch,
} from '@/lib/routing/table-search'
export type TokenSearch = PaginationSearch & {
  q: string
  state: 'all' | 'active' | 'disabled' | 'provisioning' | 'revoking'
}
export const tokenSearchDefaults: TokenSearch = {
  ...paginationSearchDefaults,
  q: '',
  state: 'all',
}
export function parseTokenSearch(search: Record<string, unknown>): TokenSearch {
  return {
    ...parsePaginationSearch(search),
    q: searchText(search.q),
    state: searchChoice(
      search.state,
      ['all', 'active', 'disabled', 'provisioning', 'revoking'] as const,
      'all',
    ),
  }
}
