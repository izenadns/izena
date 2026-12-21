/** Read a complete catalog from a public API that exposes offset pages. */
export async function collectPaginatedItems<T extends { id: string }>(
  readPage: (options: { limit: number; offset: number }) => Promise<{
    items: T[]
    total: number
  }>,
  signal?: AbortSignal,
): Promise<T[]> {
  const items: T[] = []
  const ids = new Set<string>()
  let total: number | undefined
  while (true) {
    signal?.throwIfAborted()
    const page = await readPage({ limit: 100, offset: items.length })
    signal?.throwIfAborted()
    total ??= page.total
    for (const item of page.items) ids.add(item.id)
    if (
      page.total !== total ||
      ids.size !== items.length + page.items.length ||
      items.length + page.items.length > total ||
      (!page.items.length && items.length < total)
    )
      throw new Error(
        'The directory changed while loading. Refresh and try again.',
      )
    items.push(...page.items)
    if (items.length === total) return items
  }
}
