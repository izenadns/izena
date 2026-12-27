package census

// Resource buckets supplement the common environment and access categories.
var resourceBuckets = map[string]string{
	"rrset": "records", "record": "records", "zone": "zones", "dnssec": "dnssec", "server": "servers",
}
