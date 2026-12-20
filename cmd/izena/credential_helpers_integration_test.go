//go:build integration

package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
)

func testGroupConflicts(t *testing.T, web func(string, string, string, int) string, group api.Group, memberID uuid.UUID) {
	t.Helper()
	const groups = "/api/v1/groups"
	conflict := fmt.Sprintf(`{"name":%q}`, group.Name)
	duplicate := decodeResponse[api.Problem](t, []byte(web("POST", groups, conflict, 409)))
	if duplicate.Code != "group_exists" || !strings.Contains(duplicate.Detail, "A group with that name already exists") {
		t.Fatalf("unexpected duplicate group problem: %+v", duplicate)
	}
	otherName := "Integration auditors " + uuid.NewString()
	other := decodeResponse[api.Group](t, []byte(web("POST", groups, fmt.Sprintf(`{"name":%q}`, otherName), 201)))
	path := groups + "/" + other.Id.String()
	web("PATCH", path, conflict, 409)
	current := decodeResponse[api.Group](t, []byte(web("GET", groups+"/"+group.Id.String(), "", 200)))
	if current.Name != group.Name || !slices.Equal(current.MemberIds, []uuid.UUID{memberID}) {
		t.Fatalf("original group changed after conflict: %+v", current)
	}
	if renamed := decodeResponse[api.Group](t, []byte(web("GET", path, "", 200))); renamed.Name != otherName || len(renamed.MemberIds) != 0 {
		t.Fatalf("renamed group changed after conflict: %+v", renamed)
	}
	web("DELETE", path, "", 204)
}
