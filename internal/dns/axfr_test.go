package dns

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
)

func TestAxfrZoneAuthorizationFailurePerformsNoOutboundCall(t *testing.T) {
	mutator := &fakeActionMutator{fakeZoneMutator: &fakeZoneMutator{fakeZoneReader: fakeZoneReader{zone: connector.Zone{ID: "example.org.", Name: "example.org.", Kind: "secondary"}}}}
	service, err := newTestService(fakeServerReader{mutator: mutator, err: authz.ErrForbidden}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.AxfrZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.")
	if !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("error = %v, want forbidden", err)
	}
	if mutator.axfrCalls != 0 {
		t.Fatalf("axfr calls = %d, want zero", mutator.axfrCalls)
	}
}
