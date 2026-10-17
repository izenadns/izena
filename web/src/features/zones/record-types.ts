/** Categorical metadata for RR type marks in the DNS workbench. */
type RecordCategory =
  | 'address'
  | 'alias'
  | 'authority'
  | 'service'
  | 'mail'
  | 'security'
  | 'metadata'
  | 'location'
  | 'meta'
  | 'dynamic'
  | 'unknown'

// IANA codes: https://www.iana.org/assignments/dns-parameters#dns-parameters-4
// ALIAS and LUA: https://github.com/PowerDNS/pdns/blob/master/pdns/qtype.cc
const recordTypes: Record<string, readonly [number, RecordCategory]> = {
  A: [1, 'address'],
  AAAA: [28, 'address'],
  A6: [38, 'address'],
  APL: [42, 'address'],
  DHCID: [49, 'address'],
  EID: [31, 'address'],
  NIMLOC: [32, 'address'],
  HIP: [55, 'address'],
  HHIT: [67, 'address'],
  BRID: [68, 'address'],
  NID: [104, 'address'],
  L32: [105, 'address'],
  L64: [106, 'address'],
  LP: [107, 'address'],
  EUI48: [108, 'address'],
  EUI64: [109, 'address'],
  CLA: [263, 'address'],
  IPN: [264, 'address'],
  CNAME: [5, 'alias'],
  DNAME: [39, 'alias'],
  PTR: [12, 'alias'],
  'NSAP-PTR': [23, 'alias'],
  ALIAS: [65401, 'alias'],
  NS: [2, 'authority'],
  SOA: [6, 'authority'],
  CSYNC: [62, 'authority'],
  DSYNC: [66, 'authority'],
  WKS: [11, 'service'],
  AFSDB: [18, 'service'],
  RT: [21, 'service'],
  SRV: [33, 'service'],
  NAPTR: [35, 'service'],
  KX: [36, 'service'],
  SVCB: [64, 'service'],
  HTTPS: [65, 'service'],
  URI: [256, 'service'],
  AMTRELAY: [260, 'service'],
  MD: [3, 'mail'],
  MF: [4, 'mail'],
  MB: [7, 'mail'],
  MG: [8, 'mail'],
  MR: [9, 'mail'],
  MINFO: [14, 'mail'],
  MX: [15, 'mail'],
  PX: [26, 'mail'],
  SPF: [99, 'mail'],
  MAILB: [253, 'mail'],
  MAILA: [254, 'mail'],
  SIG: [24, 'security'],
  KEY: [25, 'security'],
  NXT: [30, 'security'],
  CERT: [37, 'security'],
  DS: [43, 'security'],
  SSHFP: [44, 'security'],
  IPSECKEY: [45, 'security'],
  RRSIG: [46, 'security'],
  NSEC: [47, 'security'],
  DNSKEY: [48, 'security'],
  NSEC3: [50, 'security'],
  NSEC3PARAM: [51, 'security'],
  TLSA: [52, 'security'],
  SMIMEA: [53, 'security'],
  RKEY: [57, 'security'],
  TALINK: [58, 'security'],
  CDS: [59, 'security'],
  CDNSKEY: [60, 'security'],
  OPENPGPKEY: [61, 'security'],
  ZONEMD: [63, 'security'],
  TKEY: [249, 'security'],
  TSIG: [250, 'security'],
  CAA: [257, 'security'],
  TA: [32768, 'security'],
  DLV: [32769, 'security'],
  TXT: [16, 'metadata'],
  HINFO: [13, 'metadata'],
  RP: [17, 'metadata'],
  NINFO: [56, 'metadata'],
  UINFO: [100, 'metadata'],
  UID: [101, 'metadata'],
  GID: [102, 'metadata'],
  UNSPEC: [103, 'metadata'],
  AVC: [258, 'metadata'],
  DOA: [259, 'metadata'],
  RESINFO: [261, 'metadata'],
  WALLET: [262, 'metadata'],
  UNECE: [69, 'metadata'],
  ISO: [70, 'metadata'],
  NULL: [10, 'metadata'],
  SINK: [40, 'metadata'],
  X25: [19, 'location'],
  ISDN: [20, 'location'],
  NSAP: [22, 'location'],
  GPOS: [27, 'location'],
  LOC: [29, 'location'],
  ATMA: [34, 'location'],
  OPT: [41, 'meta'],
  NXNAME: [128, 'meta'],
  IXFR: [251, 'meta'],
  AXFR: [252, 'meta'],
  ANY: [255, 'meta'],
  LUA: [65402, 'dynamic'],
  ADDR: [65400, 'unknown'],
  DELEGPARAM: [54, 'unknown'],
  DELEG: [61440, 'unknown'],
}

const recordTypeNamesByCode = new Map(
  Object.entries(recordTypes).map(([name, [code]]) => [code, name]),
)

const legacyTypes = new Set([
  'MD',
  'MF',
  'MB',
  'MG',
  'MR',
  'MINFO',
  'MAILA',
  'MAILB',
  'WKS',
  'NULL',
  'SINK',
  'NXT',
  'A6',
  'SIG',
  'KEY',
  'GPOS',
  'X25',
  'ISDN',
  'NSAP',
  'NSAP-PTR',
  'ATMA',
  'EID',
  'NIMLOC',
  'SPF',
  'UINFO',
  'UID',
  'GID',
  'UNSPEC',
  'RT',
  'PX',
  'TALINK',
  'DLV',
  'RKEY',
  'APL',
])

function normalizeRRType(type: string): string {
  const normalized = type.trim().toUpperCase()
  return normalized === '*' ? 'ANY' : normalized
}

/** Compare mutation targets by DNS type identity without changing their display. */
export function rrTypeIdentity(type: string): string {
  const normalized = normalizeRRType(type)
  const numeric = /^TYPE(\d+)$/.exec(normalized)
  if (!numeric) return normalized
  const code = Number(numeric[1])
  if (code > 65535) return normalized
  return recordTypeNamesByCode.get(code) ?? `TYPE${code}`
}

const managedDNSSECRRTypes = new Set([
  'CDNSKEY',
  'CDS',
  'DS',
  'DLV',
  'DNSKEY',
  'KEY',
  'NSEC',
  'NSEC3',
  'NSEC3PARAM',
  'NXT',
  'RRSIG',
  'SIG',
  'TA',
])

export function isManagedRRType(type: string): boolean {
  const normalized = rrTypeIdentity(type)
  return normalized === 'SOA' || managedDNSSECRRTypes.has(normalized)
}

export function isLegacyRRType(type: string): boolean {
  return legacyTypes.has(normalizeRRType(type))
}

export function rrCategory(type: string): RecordCategory {
  return recordTypes[normalizeRRType(type)]?.[1] ?? 'unknown'
}

const descriptions: Record<string, string> = {
  A: 'Maps a name to an IPv4 address.',
  AAAA: 'Maps a name to an IPv6 address.',
  CNAME: 'Makes one name an alias of another name.',
  DNAME: 'Redirects names below one point in the DNS tree.',
  PTR: 'Maps an address back to a name for reverse DNS.',
  NS: 'Lists the name servers authoritative for a zone or delegation.',
  SOA: 'Sets the primary name server and timing details for a zone.',
  CSYNC: 'Signals that a child zone has data to synchronize with its parent.',
  MX: 'Lists the mail servers that receive mail for a domain.',
  SPF: 'Legacy format for publishing a domain’s email-sending policy.',
  SRV: 'Publishes the host and port for a named service.',
  NAPTR: 'Defines rules for finding services from a name or number.',
  SVCB: 'Publishes connection details for a service.',
  HTTPS: 'Publishes connection details for an HTTPS service.',
  URI: 'Associates a name with a service URI.',
  TXT: 'Stores text used by domain verification and service policies.',
  HINFO: 'Publishes host hardware and operating system details.',
  CAA: 'Lists which certificate authorities may issue certificates for a domain.',
  DS: 'Links a delegated zone to its DNSSEC key.',
  DNSKEY: 'Publishes a public key used to secure a zone with DNSSEC.',
  RRSIG: 'Carries a DNSSEC signature for a set of records.',
  NSEC: 'Proves which record types exist at a name with DNSSEC.',
  NSEC3: 'Proves which names exist in a zone with DNSSEC.',
  TLSA: 'Associates a TLS certificate or key with a service using DANE.',
  SSHFP: 'Publishes an SSH host key fingerprint for a server.',
  LOC: 'Publishes geographic coordinates for a name.',
}

export function rrTypeDescription(type: string): string {
  return (
    descriptions[normalizeRRType(type)] ??
    'Stores values for this type as raw DNS presentation-format data.'
  )
}

export function rrColor(type: string): string {
  return `var(--record-${rrCategory(type)})`
}

/** Canonical display order for RR types in the list and creation selector. */
export const rrTypeOrder = [
  'SOA',
  'DS',
  'DNSKEY',
  'RRSIG',
  'NSEC',
  'NSEC3',
  'NSEC3PARAM',
  'CDS',
  'CDNSKEY',
  'A',
  'AAAA',
  'CNAME',
  'NS',
  'MX',
  'SRV',
  'TXT',
  'CAA',
  'PTR',
  'DNAME',
  'NAPTR',
  'SVCB',
  'HTTPS',
  'URI',
  'TLSA',
  'SSHFP',
] as const

export const creatableRRTypes = rrTypeOrder.filter(
  (type) => !isManagedRRType(type),
)

export const recordCategoryLabels: Record<RecordCategory, string> = {
  address: 'Address',
  alias: 'Alias',
  authority: 'Authority',
  service: 'Service',
  mail: 'Mail',
  security: 'Security',
  metadata: 'Metadata',
  location: 'Location',
  meta: 'Protocol',
  dynamic: 'Dynamic',
  unknown: 'Other',
}
