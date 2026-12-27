package main

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/access"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
)

func TestGrantTargetsRoundTripWithoutCollapsingParents(t *testing.T) {
	id := uuid.New()
	values := []api.ResourceTarget{{Parent: api.ResourceParent{Kind: "fixture", Id: id}, ItemId: "opaque/name?one,two"}, {Parent: api.ResourceParent{Kind: "other", Id: id}, ItemId: "opaque/name?one,two"}}
	targets := grantTargets(&values)
	if len(targets) != 2 || targets[0] == targets[1] || targets[0].ItemID != values[0].ItemId {
		t.Fatalf("targets = %+v", targets)
	}
	response := grantResponse(access.Grant{Principal: authz.User(uuid.New()), Scope: access.ScopeSelectedItems, Targets: targets})
	if response.Scope != api.EnvironmentGrantScopeSelectedItems || len(response.Targets) != 2 || response.Targets[0] != values[0] || response.Targets[1] != values[1] {
		t.Fatalf("round trip = %+v", response)
	}
}

func TestGrantMutationProblems(t *testing.T) {
	for _, test := range []struct {
		err    error
		status int
		code   string
	}{
		{authz.ErrForbidden, http.StatusForbidden, "forbidden"},
		{access.ErrTargetsChanged, http.StatusConflict, "targets_changed"},
	} {
		problem := handlerProblem(t, environmentGrantMutationError(test.err, http.MethodPost))
		if problem.Status != test.status || problem.Code != test.code {
			t.Errorf("%v returned %+v, want %d %s", test.err, problem, test.status, test.code)
		}
	}
}

func TestDisableSoleOwnerServiceAccountReturnsConflict(t *testing.T) {
	body := handlerProblem(t, globalServiceAccountError(fmt.Errorf("disable account: %w", authz.ErrLastOwner), "disable"))
	if body.Status != 409 || body.Code != "last_owner" {
		t.Fatalf("problem = %+v", body)
	}
}
