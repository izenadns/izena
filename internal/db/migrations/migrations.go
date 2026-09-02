package migrations

import (
	"embed"

	"github.com/izenadns/izena/internal/locking"
)

// FS contains the project-owned forward migrations shipped with the binary.
//
//go:embed *.sql
var FS embed.FS

const (
	VersionTable = "izena.schema_version"

	// AdvisoryLockKey serializes database startup with identity and grant writes.
	AdvisoryLockKey = locking.MembershipMutationLockKey
)
