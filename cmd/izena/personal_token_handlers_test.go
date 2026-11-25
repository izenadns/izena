package main

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/httpserver"
)

func TestPersonalTokenResponseRejectsMalformedStoredReferences(t *testing.T) {
	for _, grant := range []db.CredentialGrant{
		{Role: "viewer"},
		{EnvironmentID: uuid.New(), ZoneID: new("example."), Role: "viewer"},
	} {
		_, err := personalTokenResponse(db.APITokenRecord{Grants: []db.CredentialGrant{grant}})
		if !errors.Is(err, httpserver.ErrOperationUnavailable) {
			t.Fatalf("malformed reference error = %v", err)
		}
	}
}
