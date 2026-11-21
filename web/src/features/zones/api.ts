import * as api from '@/lib/api/openapi.gen'

export type Zone = api.Zone

export type RRset = api.RRset

export type RecordRow = Omit<RRset, 'records'> & {
  records: (RRset['records'][number] & {
    options?: api.DNSRecordInputOptions
  })[]
  recordId?: string
}
