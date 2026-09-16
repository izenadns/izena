import { useLayoutEffect } from 'react'

import { getDocumentTitle } from '@/lib/routing/document-title'

export function useDocumentTitle(label: string) {
  const title = getDocumentTitle(label)

  useLayoutEffect(() => {
    const previousTitle = document.title
    document.title = title
    const element = document.head.querySelector('title')
    return () => {
      // Route navigation replaces its title element. Only restore the element
      // this temporary override still owns, never the destination's title.
      if (element?.isConnected && element.textContent === title)
        element.textContent = previousTitle
    }
  }, [title])
}
