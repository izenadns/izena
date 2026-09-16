import type { ReactNode } from 'react'

/** A ruled section shared by contextual rails and activity panels. */
export function InspectorSection({
  title,
  action,
  children,
}: {
  title: ReactNode
  action?: ReactNode
  children: ReactNode
}) {
  return (
    <section className="border-border border-b px-4 py-4">
      <div className="mb-3 flex items-center justify-between gap-3">
        <h2 className="label">{title}</h2>
        {action}
      </div>
      {children}
    </section>
  )
}
