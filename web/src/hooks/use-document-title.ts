import { useLayoutEffect } from 'react'

import { getDocumentTitle } from '@/lib/routing/document-title'

export function useDocumentTitle(label: string) {
  const title = getDocumentTitle(label)

  useLayoutEffect(() => {
    const existing = document.head.querySelector('title')
    const previousTitle = existing?.textContent
    document.title = title
    const element = existing ?? document.head.querySelector('title')
    return () => {
      // Route navigation replaces its title element. Only restore the element
      // this temporary override still owns, never the destination's title.
      if (!element?.isConnected || element.textContent !== title) return
      // Before the router mounts, setting document.title creates a new tag.
      if (previousTitle === undefined) element.remove()
      else element.textContent = previousTitle
    }
  }, [title])
}
