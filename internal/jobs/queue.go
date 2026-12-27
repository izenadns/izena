package jobs

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

// Leave familiar IDs readable in metrics. River limits queue names to 64
// bytes and allows only lowercase words with single separators. Reserve the
// hash- prefix so a literal ID cannot alias an encoded one.
var readableQueueID = regexp.MustCompile(`^[a-z0-9]+([-_][a-z0-9]+)*$`)

// QueueName pairs an internal work kind with an arbitrary resource ID.
func QueueName(kind, id string) string {
	prefix := "izena_" + kind + "_v1_"
	if len(prefix)+len(id) <= 64 && !strings.HasPrefix(id, "hash-") && readableQueueID.MatchString(id) {
		return prefix + id
	}
	sum := sha256.Sum256([]byte(id))
	return prefix + "hash-" + hex.EncodeToString(sum[:16])
}
