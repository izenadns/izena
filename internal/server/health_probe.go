package server

import (
	"context"
	"time"

	"github.com/izenadns/izena/internal/db"
)

const DefaultHealthCheckInterval = time.Minute

// ProbeHealth leaves the database free while waiting for connector admission.
func (s *Service) ProbeHealth(ctx context.Context, record db.ServerRecord, timeout time.Duration) TestResult {
	credentials, err := s.decryptConnectionSecrets(record)
	if err != nil {
		return TestResult{Status: "failed", Code: stringPointer("invalid_server")}
	}
	return s.probeRecord(ctx, record, credentials, timeout)
}

// PersistHealth compares the original configuration and diagnostic revisions.
// An explicit retest or later configuration always wins.
func (s *Service) PersistHealth(ctx context.Context, record db.ServerRecord, result TestResult) error {
	_, err := s.persistTestResultAt(ctx, record, result, false)
	return err
}
