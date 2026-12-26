package locking

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

// DNSZoneKey uses PostgreSQL's separate two-integer advisory lock space.
// The same upstream can be registered in several environments. A collision
// only delays unrelated writes, never grants access to a registration.
func DNSZoneKey(provider, target, zone string) [2]int32 {
	sum := sha256.Sum256(fmt.Appendf(nil, "izena/dns-zone/v1:%d:%s%d:%s%s", len(provider), provider, len(target), target, zone))
	var key [2]int32
	_, _ = binary.Decode(sum[:], binary.BigEndian, &key)
	return key
}
