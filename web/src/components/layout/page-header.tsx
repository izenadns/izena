export function PageHeader({
  eyebrow,
  title,
  description,
}: {
  eyebrow?: string
  title: string
  description?: string
}) {
  return (
    <header>
      {eyebrow ? <p className="label text-eyebrow mb-3">{eyebrow}</p> : null}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <h1 className="page-heading font-display font-semibold tracking-[-0.02em]">
          {title}
        </h1>
      </div>
      {description ? (
        <p className="page-description text-text-muted max-w-140">
          {description}
        </p>
      ) : null}
    </header>
  )
}
