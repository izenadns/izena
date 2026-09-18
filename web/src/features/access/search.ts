import {
  paginationSearchDefaults,
  parsePaginationSearch,
  parseSortingSearch,
  searchChoice,
  type PaginationSearch,
} from '@/lib/routing/table-search'
export type AccessSearch = PaginationSearch & {
  principal: 'all' | 'user' | 'group' | 'service_account'
  sort: string
}
export const accessSearchDefaults: AccessSearch = {
  ...paginationSearchDefaults,
  principal: 'all',
  sort: '',
}
export function parseAccessSearch(
  search: Record<string, unknown>,
): AccessSearch {
  return {
    ...parsePaginationSearch(search),
    principal: searchChoice(
      search.principal,
      ['all', 'user', 'group', 'service_account'] as const,
      'all',
    ),
    sort: parseSortingSearch(search.sort, ['principal', 'principal_kind'], ''),
  }
}
