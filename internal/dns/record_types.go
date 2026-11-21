package dns

import "slices"

// canCreateRecordType lists the ordinary types Izena can validate and edit.
// SOA has its own editor, and DNSSEC administration has its own operations.
func canCreateRecordType(recordType string) bool {
	switch recordType {
	case "A", "AAAA", "CAA", "CNAME", "DNAME", "HTTPS", "MX", "NAPTR", "NS",
		"PTR", "SRV", "SSHFP", "SVCB", "TLSA", "TXT", "URI":
		return true
	default:
		return false
	}
}

func CreatableRecordTypes(offered, managed []string) []string {
	result := make([]string, 0, len(offered))
	for _, recordType := range offered {
		if canCreateRecordType(recordType) && !slices.Contains(managed, recordType) {
			result = append(result, recordType)
		}
	}
	return result
}
