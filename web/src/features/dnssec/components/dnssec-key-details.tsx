import { MetadataList } from '@/components/data-display/metadata-list'
import type { DNSSEC } from '@/features/dnssec/api'

const dnssecAlgorithmLabels: Record<string, string> = {
  ECDSAP256SHA256: 'ECDSA P-256 with SHA-256',
  ECDSAP384SHA384: 'ECDSA P-384 with SHA-384',
  ED25519: 'Ed25519',
  ED448: 'Ed448',
  '13': 'ECDSA P-256 with SHA-256',
  '14': 'ECDSA P-384 with SHA-384',
  '15': 'Ed25519',
  '16': 'Ed448',
}

const dnssecDigestLabels: Record<string, string> = {
  '1': 'SHA-1',
  '2': 'SHA-256',
  '4': 'SHA-384',
}

function formatDNSSECAlgorithm(value: string) {
  return dnssecAlgorithmLabels[value.toUpperCase()] ?? value
}

function dnssecKeyTypeLabel(keyType: string) {
  const labels: Record<string, string> = {
    csk: 'Combined signing key',
    ksk: 'Key signing key',
    zsk: 'Zone signing key',
  }
  return labels[keyType.toLowerCase()] ?? keyType
}

export function DNSSECKeyDetails({ dnssec }: { dnssec: DNSSEC }) {
  const keys = dnssec.keys ?? []
  const dsRecords = keys.flatMap((key) => key.ds ?? [])

  return (
    <div className="mt-3 grid gap-3 text-[11px]">
      <MetadataList
        items={[
          {
            label: 'Signing material',
            value:
              dnssec.active === undefined
                ? 'Not reported'
                : dnssec.active
                  ? 'Active'
                  : 'Inactive',
          },
          ...(dnssec.delegated === undefined
            ? []
            : [
                {
                  label: 'Delegation DS',
                  value: dnssec.delegated ? 'Present' : 'Absent',
                },
              ]),
        ]}
      />
      {keys.map((key) => (
        <section
          key={`${key.key_type}-${key.id}`}
          className="border-border border-t pt-2"
        >
          <div className="label mb-2">{dnssecKeyTypeLabel(key.key_type)}</div>
          <MetadataList
            items={[
              {
                label: 'Key tag',
                value: key.key_tag,
                technical: true,
              },
              {
                label: 'Algorithm',
                value: key.algorithm
                  ? formatDNSSECAlgorithm(key.algorithm)
                  : '—',
              },
              {
                label: 'Public key size',
                value: key.bits === undefined ? '—' : `${key.bits} bits`,
              },
              {
                label: 'Status',
                value: [
                  key.active ? 'active' : 'inactive',
                  key.published ? 'published' : 'not published',
                ].join(' · '),
              },
            ]}
          />
        </section>
      ))}
      {dsRecords.map((record, index) => {
        const [keyTag = '', algorithm = '', digestType = '', ...digestParts] =
          record.trim().split(/\s+/)
        const digest = digestParts.join(' ')
        const parsed = Boolean(keyTag && algorithm && digestType && digest)
        return (
          <section
            key={`${record}-${index}`}
            className="border-border border-t pt-2"
          >
            <div className="label mb-2">Parent delegation</div>
            {parsed ? (
              <MetadataList
                items={[
                  { label: 'Key tag', value: keyTag, technical: true },
                  {
                    label: 'Algorithm',
                    value: `${formatDNSSECAlgorithm(algorithm)} (${algorithm})`,
                  },
                  {
                    label: 'Digest type',
                    value: `${dnssecDigestLabels[digestType] ?? `Type ${digestType}`} (${digestType})`,
                  },
                ]}
              />
            ) : null}
            <div className="mt-2">
              <div className="text-text-faint mb-1">Digest</div>
              <code className="text-text-muted block font-mono text-[10px] leading-relaxed break-all">
                {parsed ? digest : record}
              </code>
            </div>
          </section>
        )
      })}
      {keys.length === 0 && dsRecords.length === 0 ? (
        <p className="text-text-faint">No public key metadata was returned.</p>
      ) : null}
      {dnssec.keys_complete === false ? (
        <p className="text-text-faint">Public key inventory is incomplete.</p>
      ) : null}
    </div>
  )
}
