package main

import (
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/access"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
)

func TestGrantTargetsRoundTripWithoutCollapsingServers(t *testing.T) {
	firstServer, secondServer := uuid.New(), uuid.New()
	values := []api.ZoneGrantTarget{{ServerId: firstServer, ZoneId: "opaque/zone?one,two"}, {ServerId: secondServer, ZoneId: "opaque/zone?one,two"}}
	targets := zoneGrantTargets(values)
	if len(targets) != 2 || targets[0] == targets[1] || targets[0].ZoneID != values[0].ZoneId {
		t.Fatalf("targets = %+v", targets)
	}
	response := grantResponse(access.Grant{Principal: authz.User(uuid.NewString()), ZoneTargets: targets})
	if len(response.ZoneTargets) != 2 || response.ZoneTargets[0] != values[0] || response.ZoneTargets[1] != values[1] {
		t.Fatalf("round trip = %+v", response.ZoneTargets)
	}
}

func TestDisableSoleOwnerServiceAccountReturnsConflict(t *testing.T) {
	body := handlerProblem(t, disableGlobalServiceAccountStatusError(fmt.Errorf("disable account: %w", authz.ErrLastOwner)))
	if body.Status != 409 || body.Code != "last_owner" {
		t.Fatalf("problem = %+v", body)
	}
}
