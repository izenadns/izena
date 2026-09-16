import { useLayoutEffect, useRef, type ReactNode } from 'react'

import { chromeMenuPosition } from './chrome-menu-position'

export function ChromeMenuPanel({
  children,
  label,
}: {
  children: ReactNode
  label: string
}) {
  const panelRef = useRef<HTMLDivElement>(null)

  useLayoutEffect(() => {
    const panel = panelRef.current
    const anchor = panel?.parentElement
    if (!panel || !anchor) return

    const position = () => {
      const viewport = window.visualViewport
      const bounds = {
        left: viewport?.offsetLeft ?? 0,
        right:
          (viewport?.offsetLeft ?? 0) + (viewport?.width ?? window.innerWidth),
        top: viewport?.offsetTop ?? 0,
        bottom:
          (viewport?.offsetTop ?? 0) + (viewport?.height ?? window.innerHeight),
      }
      // Width affects wrapping and therefore the natural scroll height.
      panel.style.width = `${Math.max(0, Math.min(230, bounds.right - bounds.left))}px`
      const placement = chromeMenuPosition({
        anchor: anchor.getBoundingClientRect(),
        bounds,
        height: panel.scrollHeight + panel.offsetHeight - panel.clientHeight,
      })
      const containingBlock = panel.offsetParent
      if (!(containingBlock instanceof HTMLElement)) return
      const origin = containingBlock.getBoundingClientRect()
      panel.style.left = `${placement.left - origin.left - containingBlock.clientLeft + containingBlock.scrollLeft}px`
      panel.style.top = `${placement.top - origin.top - containingBlock.clientTop + containingBlock.scrollTop}px`
      panel.style.maxHeight = `${placement.maxHeight}px`
      panel.style.visibility = placement.hidden ? 'hidden' : 'visible'
    }

    position()
    const observer =
      typeof ResizeObserver !== 'undefined'
        ? new ResizeObserver(position)
        : undefined
    observer?.observe(anchor)
    observer?.observe(panel)
    window.addEventListener('resize', position)
    window.addEventListener('scroll', position, true)
    window.visualViewport?.addEventListener('resize', position)
    window.visualViewport?.addEventListener('scroll', position)
    return () => {
      observer?.disconnect()
      window.removeEventListener('resize', position)
      window.removeEventListener('scroll', position, true)
      window.visualViewport?.removeEventListener('resize', position)
      window.visualViewport?.removeEventListener('scroll', position)
    }
  }, [children])

  return (
    <div
      ref={panelRef}
      className="bg-chrome border-chrome-border invisible absolute z-50 w-[230px] overflow-y-auto overscroll-contain border"
      aria-label={label}
    >
      {children}
    </div>
  )
}
