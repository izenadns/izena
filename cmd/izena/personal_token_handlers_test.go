package main

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/serviceaccount"
)

func TestPersonalTokenResponseRejectsMalformedStoredReferences(t *testing.T) {
	for _, grant := range []authz.CredentialGrant{
		{EnvironmentID: "invalid", Role: authz.RelationViewer},
		{EnvironmentID: uuid.NewString(), ServerID: "invalid", ZoneID: "example.", Role: authz.RelationViewer},
	} {
		_, err := personalTokenResponse(serviceaccount.PersonalToken{Grants: []authz.CredentialGrant{grant}})
		if !errors.Is(err, httpserver.ErrOperationUnavailable) {
			t.Fatalf("malformed reference error = %v", err)
		}
	}
}
