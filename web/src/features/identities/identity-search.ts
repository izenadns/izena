import {
  paginationSearchDefaults,
  parsePaginationSearch,
  searchChoice,
  searchText,
  type PaginationSearch,
} from '@/lib/routing/table-search'
export type IdentitySearch = PaginationSearch & {
  tab: 'users' | 'groups' | 'service-accounts'
  q: string
  status: 'all' | 'active' | 'disabled' | 'deleting'
}
export const identitySearchDefaults: IdentitySearch = {
  ...paginationSearchDefaults,
  tab: 'users',
  q: '',
  status: 'all',
}
export function parseIdentitySearch(
  search: Record<string, unknown>,
): IdentitySearch {
  return {
    ...parsePaginationSearch(search),
    tab: searchChoice(
      search.tab,
      ['users', 'groups', 'service-accounts'] as const,
      'users',
    ),
    q: searchText(search.q),
    status: searchChoice(
      search.status,
      ['all', 'active', 'disabled', 'deleting'] as const,
      'all',
    ),
  }
}
