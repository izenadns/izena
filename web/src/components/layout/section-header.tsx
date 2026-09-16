import type { ReactNode } from 'react'

export function SectionHeader({
  title,
  actions,
}: {
  title: ReactNode
  actions?: ReactNode
}) {
  return (
    <header className="border-border px-page-gutter flex flex-wrap items-end justify-between gap-4 border-b py-4">
      <div className="min-w-0">
        <h1 className="font-display truncate text-[26px] leading-none font-semibold tracking-tight md:text-[32px]">
          {title}
        </h1>
      </div>
      {actions ? (
        <div className="flex flex-wrap items-center gap-2">{actions}</div>
      ) : null}
    </header>
  )
}
