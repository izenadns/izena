/** Read a complete catalog from a public API that exposes offset pages. */
export async function collectPaginatedItems<T>(
  readPage: (options: { limit: number; offset: number }) => Promise<{
    items: T[]
    total: number
  }>,
  signal?: AbortSignal,
): Promise<T[]> {
  const items: T[] = []
  while (true) {
    signal?.throwIfAborted()
    const page = await readPage({ limit: 100, offset: items.length })
    signal?.throwIfAborted()
    if (!page.items.length) {
      if (items.length < page.total)
        throw new Error(
          'The directory changed while loading. Refresh and try again.',
        )
      return items
    }
    items.push(...page.items)
    if (items.length >= page.total) return items
  }
}
