package dns

import (
	"errors"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/providerlimit"
	"github.com/izenadns/izena/internal/server"
)

func hasBothRecords(rows []Record, a, b Record) bool {
	return reflect.DeepEqual(rows, []Record{a, b}) || reflect.DeepEqual(rows, []Record{b, a})
}

func TestMemberEditPreservesCurrentData(t *testing.T) {
	a, b, c, d := Record{Content: "192.0.2.1"}, Record{Content: "192.0.2.2"}, Record{Content: "192.0.2.3"}, Record{Content: "192.0.2.4"}
	base := testSet()
	base.Records = []Record{a, b}
	live := base
	live.TTL = 120
	live.Comments = []Comment{{Content: "updated elsewhere"}}
	live.Records = []Record{c, a}
	patch := MemberPatch{Base: base, Changes: []MemberChange{{Original: &a, Replacement: &d}}}
	merged, err := patch.merge(live)
	if err != nil || merged.TTL != 120 || !reflect.DeepEqual(merged.Comments, live.Comments) || !hasBothRecords(merged.Records, c, d) {
		t.Fatalf("merge = %+v, %v", merged, err)
	}
	patch.Changes = []MemberChange{{Original: &a}, {Replacement: &d}}
	merged, err = patch.merge(live)
	if err != nil || !hasBothRecords(merged.Records, c, d) {
		t.Fatalf("remove and add = %+v, %v", merged, err)
	}
	for _, changes := range [][]MemberChange{
		{{Original: &b}}, {{Replacement: &c}}, {{Replacement: &b}}, {{Original: &a}, {Original: &a}}, {{Replacement: &d}, {Replacement: &d}},
	} {
		patch.Changes = changes
		if _, err := patch.merge(live); !errors.Is(err, ErrMemberConflict) {
			t.Errorf("overlap %+v returned %v", changes, err)
		}
	}
	patch.Changes = []MemberChange{{Original: &a}}
	live.Records = []Record{a}
	if _, err := patch.merge(live); !errors.Is(err, ErrMemberConflict) {
		t.Error("allowed removing last live value")
	}
	live.Records = []Record{a, c}
	live.Records[0].Disabled = new(true)
	if _, err := patch.merge(live); !errors.Is(err, ErrMemberConflict) {
		t.Error("ignored changed serving state")
	}
}

func TestMemberEditReusesOnlyVerifiedSources(t *testing.T) {
	a, b, c := Record{Content: "192.0.2.1"}, Record{Content: "192.0.2.2"}, Record{Content: "192.0.2.3"}
	base := testSet()
	base.Records = []Record{a, b}
	patch := MemberPatch{Base: base, Changes: []MemberChange{{Original: &a, Replacement: &b}, {Original: &b, Replacement: &c}}}
	for range 2 {
		merged, err := patch.merge(base)
		if err != nil || !hasBothRecords(merged.Records, b, c) {
			t.Fatalf("reused address: %+v, %v", merged, err)
		}
		patch.Changes[0], patch.Changes[1] = patch.Changes[1], patch.Changes[0]
	}
	live := base
	live.Records = []Record{a, {Content: b.Content, Disabled: new(true)}}
	if _, err := patch.merge(live); !errors.Is(err, ErrMemberConflict) {
		t.Fatal("overwrote a changed destination")
	}
	patch.Changes = patch.Changes[:1]
	if _, err := patch.merge(base); !errors.Is(err, ErrMemberConflict) {
		t.Fatal("overwrote an untouched destination")
	}
}

func TestEquivalentAddressCollision(t *testing.T) {
	base := RRset{Name: "www.example.org.", Type: "AAAA", Records: []Record{{Content: "2001:db8::1"}}}
	other := Record{Content: "2001:0db8:0:0:0:0:0:1", Disabled: new(true)}
	patch := MemberPatch{Base: base, Changes: []MemberChange{{Replacement: &other}}}
	if _, err := patch.merge(base); !errors.Is(err, ErrMemberConflict) {
		t.Fatal("allowed an equivalent destination")
	}
}

func TestConditionalWriteStopsBeforeDispatch(t *testing.T) {
	base := testSet()
	base.Records = append(base.Records, Record{Content: "192.0.2.2"})
	version := setVersion(t, base)
	live := base
	live.Name = "WWW.EXAMPLE.ORG."
	live.Type = "TYPE1"
	live.Records = []Record{base.Records[1], base.Records[0]}
	if setVersion(t, live) != version {
		t.Fatal("order or equivalent owner/type caused a false conflict")
	}
	live.Type = "A"
	live.TTL++
	mutator := &fakeRRsetMutator{fakeZoneMutator: testZoneMutator()}
	mutator.zone.RRsets = []RRset{live}
	service := newTestService(t, fakeServerReader{mutator: mutator}, Options{})
	actor, env, id := authz.User(uuid.New()), uuid.New(), uuid.New()
	for expected, want := range map[string]error{"": ErrVersionRequired, "bad": ErrZoneInput, version: ErrVersionMismatch, "create." + version: ErrVersionMismatch} {
		if _, err := service.ReplaceRRset(t.Context(), actor, env, id, "example.org.", expected, replaceInput(base)); !errors.Is(err, want) {
			t.Fatalf("condition %q returned %v", expected, err)
		}
	}
	patch := MemberPatch{Base: live, Changes: []MemberChange{{Original: &base.Records[0]}}}
	if _, err := service.PatchMembers(t.Context(), actor, env, id, "example.org.", version, patch); !errors.Is(err, ErrVersionMismatch) {
		t.Fatalf("accepted modified base: %v", err)
	}
	mutator.zone.ID = "example.org."
	mutator.zone.RecordInventoryIncomplete = true
	mutator.zone.Capabilities = &connector.ZoneCapabilities{RecordModel: connector.RecordModelRRsets, WriteRRsets: true, RecordTypes: []string{"A"}}
	if _, err := service.ReplaceRRset(t.Context(), actor, env, id, "example.org.", "create."+testZoneContext, replaceInput(base)); !errors.Is(err, ErrZoneMalformed) {
		t.Fatalf("incomplete inventory proved absence: %v", err)
	}
	mutator.zone.RecordInventoryIncomplete = false
	mutator.zone.Capabilities.WriteRRsets = false
	mutator.capabilitiesUnread = true
	if _, err := service.ReplaceRRset(t.Context(), actor, env, id, "example.org.", "create."+testZoneContext, replaceInput(base)); !errors.Is(err, ErrZoneUnavailable) {
		t.Fatalf("unavailable mutation capabilities: %v", err)
	}
	if mutator.replaceInput.Name != "" {
		t.Fatal("mutation reached the provider")
	}
}

func TestThrottleDuringReadbackKeepsUncertainOutcome(t *testing.T) {
	m := &fakeRRsetMutator{fakeZoneMutator: testZoneMutator(), readbackErr: &providerlimit.Deferred{Upstream: true}}
	s := newTestService(t, fakeServerReader{mutator: m}, Options{})
	_, err := s.ReplaceRRset(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", setVersion(t, testSet()), replaceInput(testSet()))
	if !errors.Is(err, ErrZoneMutationUncertain) || m.replaceInput.Name == "" {
		t.Fatalf("lost attempted write: %v", err)
	}
}

type unsentMutation struct{ error }

func (e unsentMutation) Unwrap() error         { return e.error }
func (unsentMutation) MutationAttempted() bool { return false }

func TestPreflightLossRetainsTransportClassification(t *testing.T) {
	for _, c := range []struct {
		cause     error
		transport bool
	}{
		{connector.ErrTimeout, true},
		{&connector.Error{Kind: connector.ErrUnavailable, StatusCode: 503, Code: "unavailable"}, false},
	} {
		got := mapMutationError(unsentMutation{c.cause})
		if !errors.Is(got, ErrNotDispatched) || server.TransportFailure(got) != c.transport || errors.Is(got, ErrZoneMutationUncertain) {
			t.Fatalf("misclassified %v: %v", c.cause, got)
		}
	}
}
