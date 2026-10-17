import {
  paginationSearchDefaults,
  parsePaginationSearch,
  searchText,
  type PaginationSearch,
} from '@/lib/routing/table-search'
export type EnvironmentSearch = PaginationSearch & { q: string }
export const environmentSearchDefaults: EnvironmentSearch = {
  ...paginationSearchDefaults,
  q: '',
}
export function parseEnvironmentSearch(
  search: Record<string, unknown>,
): EnvironmentSearch {
  return { ...parsePaginationSearch(search), q: searchText(search.q) }
}
