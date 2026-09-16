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
      {eyebrow ? <p className="label text-primary mb-3">{eyebrow}</p> : null}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <h1 className="text-[32px] leading-none font-semibold tracking-[-0.02em]">
          {title}
        </h1>
      </div>
      {description ? (
        <p className="text-text-muted mt-5 max-w-140 text-lg leading-6">
          {description}
        </p>
      ) : null}
    </header>
  )
}
