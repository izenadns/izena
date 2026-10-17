import { rrColor } from '../record-types'

/** Consistent categorical label for DNS record types and their narrow marker. */
export function RecordTypeLabel({
  type,
  marker = true,
  showType = true,
}: {
  type: string
  marker?: boolean
  showType?: boolean
}) {
  const normalizedType = type.trim().toUpperCase()
  const color = rrColor(normalizedType)
  return (
    <span className="record-type-label" style={{ color }}>
      {marker ? (
        <span
          className="record-type-marker"
          style={{ backgroundColor: color }}
          aria-hidden="true"
        />
      ) : null}
      {showType ? <span>{normalizedType || 'TYPE'}</span> : null}
    </span>
  )
}
