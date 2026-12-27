package dns

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/server"
)

type fakeServerReader struct {
	zone          server.Zone
	mutator       connector.ZoneMutator
	err           error
	shared        bool
	mutationCalls *int
}

type fakeZoneGrantCleaner struct {
	calls  int
	target authz.Resource
	err    error
	grants []authz.Relationship
}

func (f *fakeZoneGrantCleaner) DeleteResourceGrants(_ context.Context, resources ...authz.Resource) (bool, error) {
	f.calls++
	f.target = resources[0]
	if f.err != nil {
		return false, f.err
	}
	count := len(f.grants)
	f.grants = slices.DeleteFunc(f.grants, func(grant authz.Relationship) bool {
		return slices.Contains(resources, grant.Resource)
	})
	return len(f.grants) < count, nil
}

func (f fakeServerReader) WithZoneWrite(ctx context.Context, _ authz.Principal, env, id uuid.UUID, zone string, _ authz.Relation, run func(context.Context, server.WriteTarget) error) error {
	row := db.ServerRecord{ID: id, EnvironmentID: env, ProviderID: "fixture"}
	if f.shared {
		row.StorageConfirmed = true
		row.Members = []db.ServerEndpoint{{ID: id, LastTestStatus: new("passed")}, {ID: uuid.New(), LastTestStatus: new("passed")}}
	}
	return run(ctx, server.WriteTarget{Record: row, ZoneKey: zone, Binding: testZoneContext,
		Client: func(db.ServerEndpoint) (connector.ZoneMutator, error) {
			if f.mutationCalls != nil {
				*f.mutationCalls++
			}
			return f.mutator, f.err
		},
		Registrations: []db.ServerRegistration{{EnvironmentID: env, ID: id}}, InvalidateGrantValidation: func(context.Context) error { return nil },
	})
}

func (fakeServerReader) MarkTransportLoss(context.Context, db.ServerRecord, uuid.UUID) error {
	return nil
}
func (fakeServerReader) InvalidateZoneReads(context.Context, uuid.UUID, string) {}

type fakeZoneReader struct {
	zone connector.Zone
	err  error
}

func (f fakeZoneReader) ListZonesPage(context.Context, connector.PageInput) (connector.Page[connector.ZoneMetadata], error) {
	return connector.Page[connector.ZoneMetadata]{}, f.err
}
func (f fakeZoneReader) GetZoneMetadata(context.Context, string) (connector.ZoneMetadata, error) {
	return connector.ZoneMetadata{ID: f.zone.ID, Name: f.zone.Name, Kind: f.zone.Kind, Serial: f.zone.Serial, DeleteZone: true}, f.err
}
func (f fakeZoneReader) GetZone(context.Context, string) (connector.Zone, error) {
	return f.zone, f.err
}
func (f fakeZoneReader) GetRRset(_ context.Context, _ string, name, rrType string) (connector.RRset, error) {
	if f.err != nil {
		return connector.RRset{}, f.err
	}
	for _, value := range f.zone.RRsets {
		if strings.EqualFold(value.Name, name) && strings.EqualFold(value.Type, rrType) {
			return value, nil
		}
	}
	return connector.RRset{}, &connector.Error{Kind: connector.ErrNotFound, StatusCode: 404, Code: "rrset_not_found"}
}

type fakeDNSSECMutator struct {
	*fakeZoneMutator
	status    connector.DNSSEC
	setErr    error
	setCalls  int
	lastValue bool
	blockSet  bool
}

type fakeActionMutator struct {
	*fakeZoneMutator
	calls       []connector.ZoneAction
	actionErr   error
	blockAction bool
}

func (f *fakeActionMutator) RectifyZone(ctx context.Context, _ string) error {
	f.calls = append(f.calls, connector.ActionRectify)
	if f.blockAction {
		<-ctx.Done()
		return &connector.Error{Kind: connector.ErrTimeout}
	}
	return nil
}

func (f *fakeActionMutator) NotifyZone(context.Context, string) error {
	f.calls = append(f.calls, connector.ActionNotify)
	return f.actionErr
}

func (f *fakeActionMutator) AxfrZone(context.Context, string) error {
	f.calls = append(f.calls, connector.ActionAXFR)
	return nil
}

func (f *fakeDNSSECMutator) SetDNSSEC(ctx context.Context, _ string, enabled bool) error {
	f.setCalls++
	f.lastValue = enabled
	if f.blockSet {
		<-ctx.Done()
		return &connector.Error{Kind: connector.ErrTimeout}
	}
	return f.setErr
}

func (f *fakeDNSSECMutator) GetDNSSEC(context.Context, string) (connector.DNSSEC, error) {
	return f.status, f.err
}

type fakeZoneMutator struct {
	fakeZoneReader
	created            connector.Zone
	createErr          error
	updateErr          error
	deleteErr          error
	deleteErrs         []error
	updates            int
	deletes            int
	lastCreate         connector.ZoneCreateInput
	lastUpdate         connector.ZoneUpdateInput
	onDelete           func()
	metadataCalls      int
	metadataActions    []connector.ZoneAction
	deleteUnsupported  bool
	capabilitiesUnread bool
	updateResult       *connector.ZoneUpdateResult
	metadataContextErr error
	blockMetadata      bool
}

func (f *fakeZoneMutator) GetZoneMetadata(ctx context.Context, zoneID string) (connector.ZoneMetadata, error) {
	f.metadataCalls++
	f.metadataContextErr = ctx.Err()
	if f.blockMetadata {
		<-ctx.Done()
		return connector.ZoneMetadata{}, &connector.Error{Kind: connector.ErrTimeout}
	}
	if ctx.Err() != nil {
		return connector.ZoneMetadata{}, ctx.Err()
	}
	if f.err != nil {
		return connector.ZoneMetadata{}, f.err
	}
	zone, err := f.GetZone(ctx, zoneID)
	if err != nil {
		return connector.ZoneMetadata{}, err
	}
	return connector.ZoneMetadata{
		ID: zone.ID, Name: zone.Name, Kind: zone.Kind, Serial: zone.Serial,
		Actions: f.metadataActions, DeleteZone: !f.deleteUnsupported,
		MutationCapabilitiesUnavailable: f.capabilitiesUnread,
	}, nil
}

type fakeRRsetMutator struct {
	*fakeZoneMutator
	replaceErr   error
	replaceInput connector.RRsetReplaceInput
	readbackErr  error
	deleteErr    error
	deleteName   string
	deleteType   string
}

func (f *fakeRRsetMutator) ReplaceRRset(_ context.Context, _ string, input connector.RRsetReplaceInput) error {
	f.replaceInput = input
	f.err = f.readbackErr
	return f.replaceErr
}

func (f *fakeRRsetMutator) DeleteRRset(_ context.Context, _, name, rrType string) error {
	f.deleteName = name
	f.deleteType = rrType
	return f.deleteErr
}

func (f *fakeZoneMutator) CreateZone(_ context.Context, input connector.ZoneCreateInput) (connector.Zone, error) {
	f.lastCreate = input
	return f.created, f.createErr
}

func (f *fakeZoneMutator) UpdateZone(_ context.Context, _ string, input connector.ZoneUpdateInput) (connector.ZoneUpdateResult, error) {
	f.lastUpdate = input
	result := connector.ZoneUpdateResult{Attempted: true}
	if f.updateResult != nil {
		result = *f.updateResult
	}
	if result.Attempted {
		f.updates++
	}
	return result, f.updateErr
}

func (f *fakeZoneMutator) DeleteZone(context.Context, string) error {
	f.deletes++
	if f.onDelete != nil {
		f.onDelete()
	}
	if len(f.deleteErrs) > 0 {
		err := f.deleteErrs[0]
		f.deleteErrs = f.deleteErrs[1:]
		return err
	}
	return f.deleteErr
}

func TestGetDNSSECMapsUnsupportedProviderBehavior(t *testing.T) {
	service := newTestService(t, fakeServerReader{err: &connector.Error{Kind: connector.ErrUnsupported}}, Options{})
	_, err := service.GetDNSSEC(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.")
	if !errors.Is(err, ErrZoneUnsupported) {
		t.Fatalf("error = %v, want unsupported", err)
	}
}

func TestUpdateDNSSECHonorsOverallOperationTimeout(t *testing.T) {
	mutator := &fakeDNSSECMutator{fakeZoneMutator: &fakeZoneMutator{}, blockSet: true}
	service := newTestService(t, fakeServerReader{mutator: mutator}, Options{ActionTimeout: 10 * time.Millisecond})
	_, err := service.UpdateDNSSEC(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", testZoneContext, true)
	if !errors.Is(err, ErrZoneMutationUncertain) || !errors.Is(err, ErrZoneTimeout) {
		t.Fatalf("error = %v, want uncertain timeout", err)
	}
}

func TestUpdateDNSSECMapsUnsupportedProviderBehavior(t *testing.T) {
	mutator := &fakeDNSSECMutator{fakeZoneMutator: &fakeZoneMutator{}, setErr: &connector.Error{Kind: connector.ErrUnsupported}}
	service := newTestService(t, fakeServerReader{mutator: mutator}, Options{})
	_, err := service.UpdateDNSSEC(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", testZoneContext, true)
	if !errors.Is(err, ErrZoneUnsupported) {
		t.Fatalf("error = %v, want unsupported", err)
	}
	if mutator.updates != 0 {
		t.Fatalf("zone updates = %d, want zero", mutator.updates)
	}
}

func TestZoneActionHonorsOverallActionTimeout(t *testing.T) {
	mutator := &fakeActionMutator{
		fakeZoneMutator: &fakeZoneMutator{fakeZoneReader: fakeZoneReader{zone: connector.Zone{ID: "example.org.", Name: "example.org.", Kind: "hosted"}}, metadataActions: []connector.ZoneAction{connector.ActionRectify}},
		blockAction:     true,
	}
	service := newTestService(t, fakeServerReader{mutator: mutator}, Options{ActionTimeout: 10 * time.Millisecond})
	_, err := service.RunZoneAction(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", testZoneContext, nil, connector.ActionRectify)
	if !errors.Is(err, ErrZoneMutationUncertain) || !errors.Is(err, ErrZoneTimeout) {
		t.Fatalf("error = %v, want uncertain timeout", err)
	}
}

func TestServerFailuresBlockZoneDataAndDispatch(t *testing.T) {
	actor, env, id := authz.User(uuid.New()), uuid.New(), uuid.New()
	for _, tc := range []struct {
		cause, want error
	}{
		{authz.ErrForbidden, authz.ErrForbidden},
		{authz.ErrNotFound, ErrServerNotFound},
		{server.ErrServerNotFound, ErrServerNotFound},
		{server.ErrServerCredential, ErrZoneDependency},
		{authz.ErrAuthorizationStore, ErrZoneDependency},
	} {
		dispatch := &dispatchRecorder{}
		svc := newTestService(t, fakeServerReader{
			zone: server.Zone{Zone: connector.Zone{ID: "private"}, Role: authz.RelationAdmin}, err: tc.cause,
		}, Options{Dispatches: dispatch})
		if page, err := svc.ListZones(t.Context(), actor, env, id, connector.PageInput{}); !errors.Is(err, tc.want) || page.Items != nil {
			t.Fatalf("list after %v: got %+v, %v, want %v without data", tc.cause, page, err, tc.want)
		}
		if z, err := svc.GetZone(t.Context(), actor, env, id, "private", false); !errors.Is(err, tc.want) || z.ID != "" {
			t.Fatalf("detail after %v: %+v, %v", tc.cause, z, err)
		}
		err := svc.DeleteRRset(t.Context(), actor, env, id, "example.org.", "www.example.org.", "A", setVersion(t, testSet()))
		if !errors.Is(err, tc.want) || len(dispatch.effects) != 0 {
			t.Fatalf("edit after %v: got %v, dispatches %v", tc.cause, err, dispatch.effects)
		}
	}
}

func TestListZonesMapsUpstreamFailures(t *testing.T) {
	for _, tc := range []struct {
		kind, want error
		detail     string
	}{
		{connector.ErrTimeout, ErrZoneTimeout, ""},
		{connector.ErrAuthentication, ErrZoneAuthentication, ""},
		{connector.ErrMalformed, ErrZoneMalformed, ""},
		{connector.ErrValidation, ErrZoneValidation, "Provider rejected the zone query"},
	} {
		svc := newTestService(t, fakeServerReader{err: &connector.Error{Kind: tc.kind, Detail: tc.detail}}, Options{})
		page, err := svc.ListZones(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), connector.PageInput{})
		if !errors.Is(err, tc.want) || page.Items != nil || ErrorDetail(err) != tc.detail {
			t.Fatalf("list after %v: got %+v, %v, detail %q", tc.kind, page, err, ErrorDetail(err))
		}
	}
}

func TestZoneKindChangeInvalidatesOnlyAttemptedWrites(t *testing.T) {
	for _, tc := range []struct {
		attempt bool
		readErr error
		want    string
	}{
		{false, nil, ""}, {true, nil, "current.test."}, {true, connector.ErrTimeout, "previous.test."},
	} {
		mutator := &fakeZoneMutator{
			fakeZoneReader: fakeZoneReader{zone: connector.Zone{Kind: "native", CacheApex: "current.test."}, err: tc.readErr},
			updateResult:   &connector.ZoneUpdateResult{Attempted: tc.attempt, Previous: &connector.ZoneMetadata{CacheApex: "previous.test."}},
		}
		var apex string
		svc := newTestService(t, fakeServerReader{mutator: mutator, shared: true}, Options{Flush: func(_ context.Context, _ string, _ uuid.UUID, _ int64, value string, _ time.Time) { apex = value }})
		_, err := svc.UpdateZone(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), "opaque", testZoneContext, ZoneUpdateInput{Kind: "native"})
		if apex != tc.want || errors.Is(err, ErrZoneMutationUncertain) != (tc.readErr != nil) || tc.readErr == nil && err != nil {
			t.Fatalf("attempt %t, read %v: apex %q, err %v", tc.attempt, tc.readErr, apex, err)
		}
	}
}

func TestUpdateZoneReportsUncertainOutcomeWhenReadbackFails(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want error
	}{
		{name: "timeout", err: connector.ErrTimeout, want: ErrZoneTimeout},
		{name: "not found", err: connector.ErrNotFound, want: ErrZoneNotFound},
		{name: "validation", err: connector.ErrValidation, want: ErrZoneValidation},
		{name: "unsupported", err: connector.ErrUnsupported, want: ErrZoneUnsupported},
	} {
		t.Run(test.name, func(t *testing.T) {
			mutator := &fakeZoneMutator{fakeZoneReader: fakeZoneReader{err: &connector.Error{Kind: test.err}}}
			service := newTestService(t, fakeServerReader{mutator: mutator}, Options{})
			kind := "native"
			_, err := service.UpdateZone(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", testZoneContext, ZoneUpdateInput{Kind: kind})
			if !errors.Is(err, ErrZoneMutationUncertain) || !errors.Is(err, test.want) {
				t.Fatalf("error = %v, want uncertain %v", err, test.want)
			}
			if mutator.updates != 1 {
				t.Fatalf("update calls = %d, want one accepted mutation without retry", mutator.updates)
			}
		})
	}
}

func TestCreateZoneMapsUpstreamConflict(t *testing.T) {
	mutator := &fakeZoneMutator{createErr: &connector.Error{Kind: connector.ErrConflict}}
	service := newTestService(t, fakeServerReader{mutator: mutator}, Options{})
	_, err := service.CreateZone(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), ZoneCreateInput{Name: "example.org.", Kind: "native"})
	if !errors.Is(err, ErrZoneConflict) {
		t.Fatalf("error = %v, want zone conflict", err)
	}
}

func TestDeleteZoneDoesNotCallMutationWhenServerIsUnauthorized(t *testing.T) {
	mutator := &fakeZoneMutator{}
	service := newTestService(t, fakeServerReader{mutator: mutator, err: authz.ErrNotFound}, Options{})
	err := service.DeleteZone(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", testZoneContext)
	if !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("error = %v, want server not found", err)
	}
	if mutator.deletes != 0 {
		t.Fatalf("delete calls = %d, want zero", mutator.deletes)
	}
}

func TestDeleteZoneReportsUncertainOutcomeOnTimeout(t *testing.T) {
	mutator := &fakeZoneMutator{deleteErr: &connector.Error{Kind: connector.ErrTimeout}}
	service := newTestService(t, fakeServerReader{mutator: mutator}, Options{})
	err := service.DeleteZone(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", testZoneContext)
	if !errors.Is(err, ErrZoneMutationUncertain) || !errors.Is(err, ErrZoneTimeout) {
		t.Fatalf("error = %v, want uncertain timeout", err)
	}
}

func TestRejectedZoneDeleteLeavesOnlyUnrelatedGrants(t *testing.T) {
	environmentID, serverID := uuid.New(), uuid.New()
	selected := authz.Relationship{Principal: authz.User(uuid.New()), Relation: authz.RelationViewer, Resource: authz.Item(environmentID, authz.ResourceTarget{Parent: db.ServerParent(serverID), ItemID: "same.example."})}
	operator := selected
	operator.Principal, operator.Relation = authz.User(uuid.New()), authz.RelationOperator
	other := selected
	other.Resource.Parent.ID = uuid.New()
	cleaner := &fakeZoneGrantCleaner{grants: []authz.Relationship{selected, operator, other}}
	mutator := &fakeZoneMutator{deleteErr: &connector.Error{Kind: connector.ErrAuthentication, StatusCode: 403}}
	service := newTestService(t, fakeServerReader{mutator: mutator}, Options{ZoneGrantCleaner: cleaner})
	err := service.DeleteZone(t.Context(), authz.User(uuid.New()), environmentID, serverID, selected.Resource.ItemID, testZoneContext)
	if !errors.Is(err, ErrZoneAuthentication) || !errors.Is(err, ErrZoneGrantsRemoved) || len(cleaner.grants) != 1 || cleaner.grants[0] != other || mutator.deletes != 1 {
		t.Fatalf("failed deletion restored grants: err=%v grants=%+v deletes=%d", err, cleaner.grants, mutator.deletes)
	}
}

func TestStoppedDeletionReportsOnlyActualGrantRemovals(t *testing.T) {
	env, server := uuid.New(), uuid.New()
	resource := authz.Item(env, authz.ResourceTarget{Parent: db.ServerParent(server), ItemID: "example.org."})
	cleaner := &fakeZoneGrantCleaner{grants: []authz.Relationship{{Resource: resource}}}
	mutator := &fakeZoneMutator{}
	s := newTestService(t, fakeServerReader{mutator: mutator}, Options{ZoneGrantCleaner: cleaner, Dispatches: &dispatchRecorder{sendErr: context.DeadlineExceeded}})
	for _, removed := range []bool{true, false} {
		err := s.DeleteZone(t.Context(), authz.User(uuid.New()), env, server, "example.org.", testZoneContext)
		if !errors.Is(err, ErrNotDispatched) || errors.Is(err, ErrZoneGrantsRemoved) != removed || mutator.deletes != 0 {
			t.Fatalf("removed=%t, result=%v, sends=%d", removed, err, mutator.deletes)
		}
	}
}

func TestDeleteZoneRevokesSelectedZoneGrants(t *testing.T) {
	mutator := &fakeZoneMutator{}
	cleaner := &fakeZoneGrantCleaner{}
	environmentID, serverID := uuid.New(), uuid.New()
	service := newTestService(t, fakeServerReader{mutator: mutator}, Options{ZoneGrantCleaner: cleaner})
	if err := service.DeleteZone(t.Context(), authz.User(uuid.New()), environmentID, serverID, "example.org.", testZoneContext); err != nil {
		t.Fatalf("DeleteZone() error = %v", err)
	}
	want := authz.Item(environmentID, authz.ResourceTarget{Parent: db.ServerParent(serverID), ItemID: "example.org."})
	if cleaner.calls != 1 || cleaner.target != want {
		t.Fatalf("cleanup = %+v, want one environment zone cleanup", cleaner)
	}
}

func TestDeleteZoneWithoutCapabilityPreservesGrants(t *testing.T) {
	for _, test := range []struct {
		name       string
		unreadable bool
		want       error
	}{
		{name: "unsupported", want: ErrZoneUnsupported},
		{name: "unavailable", unreadable: true, want: ErrZoneUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			mutator := &fakeZoneMutator{deleteUnsupported: true, capabilitiesUnread: test.unreadable}
			cleaner := &fakeZoneGrantCleaner{}
			service := newTestService(t, fakeServerReader{mutator: mutator}, Options{ZoneGrantCleaner: cleaner})
			err := service.DeleteZone(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", testZoneContext)
			if !errors.Is(err, test.want) || cleaner.calls != 0 || mutator.deletes != 0 {
				t.Fatalf("DeleteZone() = %v, grant cleanup = %d, writes = %d", err, cleaner.calls, mutator.deletes)
			}
		})
	}
}

func TestDeleteZoneRetryCleansGrantsAfterCleanupFailure(t *testing.T) {
	mutator := &fakeZoneMutator{deleteErrs: []error{nil, &connector.Error{Kind: connector.ErrNotFound}}}
	cleaner := &fakeZoneGrantCleaner{err: errors.New("temporary authorization failure")}
	environmentID, serverID := uuid.New(), uuid.New()
	census := &dispatchRecorder{}
	service := newTestService(t, fakeServerReader{mutator: mutator}, Options{ZoneGrantCleaner: cleaner, Dispatches: census})
	if err := service.DeleteZone(t.Context(), authz.User(uuid.New()), environmentID, serverID, "example.org.", testZoneContext); !errors.Is(err, ErrZoneDependency) {
		t.Fatalf("first DeleteZone() error = %v, want dependency error", err)
	}
	if mutator.deletes != 0 {
		t.Fatal("grant cleanup failure triggered a delete")
	}
	cleaner.err = nil
	if err := service.DeleteZone(t.Context(), authz.User(uuid.New()), environmentID, serverID, "example.org.", testZoneContext); err != nil {
		t.Fatalf("retry DeleteZone() error = %v, want nil", err)
	}
	if cleaner.calls != 2 {
		t.Fatalf("cleanup calls = %d, want two", cleaner.calls)
	}
}

func TestDeleteZoneNotFoundStillCleansGrants(t *testing.T) {
	mutator := &fakeZoneMutator{fakeZoneReader: fakeZoneReader{err: &connector.Error{Kind: connector.ErrNotFound}}, deleteErrs: []error{&connector.Error{Kind: connector.ErrNotFound}}}
	cleaner := &fakeZoneGrantCleaner{}
	environmentID, serverID := uuid.New(), uuid.New()
	service := newTestService(t, fakeServerReader{mutator: mutator}, Options{ZoneGrantCleaner: cleaner})
	if err := service.DeleteZone(t.Context(), authz.User(uuid.New()), environmentID, serverID, "example.org.", testZoneContext); err != nil {
		t.Fatalf("DeleteZone() error = %v, want nil for already absent zone", err)
	}
	if cleaner.calls != 1 {
		t.Fatalf("cleanup calls = %d, want one", cleaner.calls)
	}
}

func TestReplaceRRsetValidatesBeforeServerMutation(t *testing.T) {
	calls := 0
	service := newTestService(t, fakeServerReader{mutationCalls: &calls}, Options{})
	_, err := service.ReplaceRRset(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", setVersion(t, testSet()), RRsetReplaceInput{
		Name: "www.example.org.", Type: "A", TTL: 300, Records: []Record{{Content: "not-an-ip"}},
	})
	if !errors.Is(err, ErrZoneInput) {
		t.Fatalf("ReplaceRRset() error = %v, want ErrZoneInput", err)
	}
	if calls != 0 {
		t.Fatalf("mutation client calls = %d, want zero", calls)
	}
}

func TestReplaceRRsetUsesCompleteInputAndReadsBackCurrentState(t *testing.T) {
	mutator := &fakeRRsetMutator{fakeZoneMutator: &fakeZoneMutator{fakeZoneReader: fakeZoneReader{zone: connector.Zone{
		RRsets: []connector.RRset{{Name: "WWW.EXAMPLE.ORG.", Type: "A", TTL: 60, Records: []connector.Record{{Content: "192.0.2.2"}}}},
	}}}}
	service := newTestService(t, fakeServerReader{mutator: mutator}, Options{})
	value, err := service.ReplaceRRset(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", setVersion(t, mutator.zone.RRsets[0]), RRsetReplaceInput{
		Name: "www.example.org", Type: "a", TTL: 300, Records: []Record{{Content: "192.0.2.1"}},
	})
	if err != nil {
		t.Fatalf("ReplaceRRset() error = %v", err)
	}
	if mutator.replaceInput.Name != "www.example.org." || mutator.replaceInput.Type != "A" || mutator.replaceInput.TTL != 300 || len(mutator.replaceInput.Records) != 1 {
		t.Fatalf("replace input = %+v", mutator.replaceInput)
	}
	if value.Name != "WWW.EXAMPLE.ORG." || value.TTL != 60 || len(value.Records) != 1 || value.Records[0].Content != "192.0.2.2" {
		t.Fatalf("readback = %+v", value)
	}
}

func TestReplaceRRsetReportsUncertainOutcomeWhenReadbackFails(t *testing.T) {
	mutator := &fakeRRsetMutator{fakeZoneMutator: testZoneMutator(), readbackErr: connector.ErrTimeout}
	service := newTestService(t, fakeServerReader{mutator: mutator}, Options{})
	_, err := service.ReplaceRRset(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", setVersion(t, testSet()), RRsetReplaceInput{
		Name: "www.example.org.", Type: "A", TTL: 300, Records: []Record{{Content: "192.0.2.1"}},
	})
	if !errors.Is(err, ErrZoneMutationUncertain) || !errors.Is(err, ErrZoneTimeout) {
		t.Fatalf("ReplaceRRset() error = %v, want uncertain timeout", err)
	}
}

func TestDeleteRRsetValidatesBeforeServerMutation(t *testing.T) {
	calls := 0
	service := newTestService(t, fakeServerReader{mutationCalls: &calls}, Options{})
	err := service.DeleteRRset(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", "", "A", setVersion(t, testSet()))
	if !errors.Is(err, ErrZoneInput) {
		t.Fatalf("DeleteRRset() error = %v, want ErrZoneInput", err)
	}
	if calls != 0 {
		t.Fatalf("mutation client calls = %d, want zero", calls)
	}
}

func TestDeleteRRsetUsesCanonicalIdentity(t *testing.T) {
	mutator := &fakeRRsetMutator{fakeZoneMutator: testZoneMutator()}
	service := newTestService(t, fakeServerReader{mutator: mutator}, Options{})
	if err := service.DeleteRRset(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", "www.example.org", "a", setVersion(t, testSet())); err != nil {
		t.Fatalf("DeleteRRset() error = %v", err)
	}
	if mutator.deleteName != "www.example.org." || mutator.deleteType != "A" {
		t.Fatalf("delete identity = %q/%q", mutator.deleteName, mutator.deleteType)
	}
}

func TestDeleteRRsetReportsUncertainOutcomeOnTimeout(t *testing.T) {
	mutator := &fakeRRsetMutator{fakeZoneMutator: testZoneMutator(), deleteErr: &connector.Error{Kind: connector.ErrTimeout}}
	service := newTestService(t, fakeServerReader{mutator: mutator}, Options{})
	err := service.DeleteRRset(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", "www.example.org.", "A", setVersion(t, testSet()))
	if !errors.Is(err, ErrZoneMutationUncertain) || !errors.Is(err, ErrZoneTimeout) {
		t.Fatalf("DeleteRRset() error = %v, want uncertain timeout", err)
	}
}

func (fakeServerReader) GetZoneSettings(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.ZoneSettings, error) {
	return connector.ZoneSettings{}, connector.ErrUnsupported
}

func (f fakeServerReader) GetDNSSEC(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.DNSSEC, error) {
	return connector.DNSSEC{}, f.err
}
func (f fakeServerReader) ListZones(context.Context, authz.Principal, uuid.UUID, uuid.UUID, connector.PageInput) (server.ZonePage, error) {
	return server.ZonePage{Items: []server.Zone{f.zone}}, f.err
}
func (f fakeServerReader) GetZoneMetadata(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (server.Zone, error) {
	return f.zone, f.err
}
func (f fakeServerReader) GetZone(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string, bool) (server.Zone, error) {
	return f.zone, f.err
}

func newTestService(t *testing.T, servers serverClientProvider, opts Options) *Service {
	t.Helper()
	if opts.Dispatches == nil {
		opts.Dispatches = &dispatchRecorder{}
	}
	if opts.Audit == nil {
		opts.Audit = (&auditMemoryStore{}).writer(t)
	}
	if opts.ZoneGrantCleaner == nil {
		opts.ZoneGrantCleaner = &fakeZoneGrantCleaner{}
	}
	service, err := NewService(servers, opts)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

const testZoneContext = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func testSet() RRset {
	return RRset{Name: "www.example.org.", Type: "A", TTL: 300, Records: []Record{{Content: "192.0.2.1"}}}
}

func testZoneMutator() *fakeZoneMutator {
	return &fakeZoneMutator{fakeZoneReader: fakeZoneReader{zone: connector.Zone{RRsets: []RRset{testSet()}}}}
}

func setVersion(t *testing.T, set RRset) string {
	t.Helper()
	v, err := (&Service{}).rrsetVersion(testZoneContext, set)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func recordVersion(t *testing.T, id string) string {
	t.Helper()
	v, err := (&Service{}).recordVersion(testZoneContext, connector.IndividualRecord{ID: id})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (f fakeZoneReader) GetDNSSEC(context.Context, string) (connector.DNSSEC, error) {
	return connector.DNSSEC{}, f.err
}
func (*fakeZoneMutator) SetDNSSEC(context.Context, string, bool) error { return nil }
func (*fakeZoneMutator) ReplaceRRset(context.Context, string, connector.RRsetReplaceInput) error {
	return nil
}
func (*fakeZoneMutator) DeleteRRset(context.Context, string, string, string) error { return nil }
func (*fakeZoneMutator) RectifyZone(context.Context, string) error                 { return nil }
func (*fakeZoneMutator) NotifyZone(context.Context, string) error                  { return nil }
func (*fakeZoneMutator) AxfrZone(context.Context, string) error                    { return nil }

type dispatchRecorder struct {
	sendErr   error
	effects   []db.DispatchEffect
	uncertain bool
}

func (*dispatchRecorder) CheckDNSDispatch(context.Context, uuid.UUID, string) error { return nil }
func (r *dispatchRecorder) BeginDNSDispatch(_ context.Context, d *db.DNSDispatch) error {
	r.effects = append(r.effects, d.Effect)
	return nil
}
func (r *dispatchRecorder) SendDNSDeletion(context.Context, db.DNSDispatch) error { return r.sendErr }
func (r *dispatchRecorder) FinishDNSDispatch(ctx context.Context, _ db.DNSDispatch, uncertain bool, _ string, finalize func(context.Context) error) (time.Time, error) {
	r.uncertain = uncertain
	return time.Now(), finalize(ctx)
}

type fakeIndividualAndSettingsMutator struct {
	*fakeRRsetMutator
}

func (f *fakeIndividualAndSettingsMutator) PatchZoneSettings(context.Context, string, connector.ZoneSettingsPatch) error {
	return nil
}

func (f *fakeIndividualAndSettingsMutator) GetZoneSettings(context.Context, string) (connector.ZoneSettings, error) {
	return connector.ZoneSettings{}, nil
}

func (f *fakeIndividualAndSettingsMutator) ListRecords(context.Context, string) ([]connector.IndividualRecord, error) {
	return nil, nil
}

func (f *fakeIndividualAndSettingsMutator) GetRecord(_ context.Context, _, recordID string) (connector.IndividualRecord, error) {
	return connector.IndividualRecord{ID: recordID}, nil
}

func (f *fakeIndividualAndSettingsMutator) CreateRecord(_ context.Context, _ string, input connector.IndividualRecordInput) (connector.IndividualRecord, error) {
	return connector.IndividualRecord{ID: "rec-1", IndividualRecordInput: input}, nil
}

func (f *fakeIndividualAndSettingsMutator) UpdateRecord(_ context.Context, _, recordID string, input connector.IndividualRecordInput) (connector.IndividualRecord, error) {
	return connector.IndividualRecord{ID: recordID, IndividualRecordInput: input}, nil
}

func (f *fakeIndividualAndSettingsMutator) DeleteRecord(context.Context, string, string) error {
	return nil
}

func TestDNSMutationEffects(t *testing.T) {
	actor, envID, serverID := authz.User(uuid.New()), uuid.New(), uuid.New()
	baseZone := connector.Zone{
		ID:   "example.test.",
		Name: "example.test.",
		Kind: "Native",
		RRsets: []connector.RRset{
			{Name: "www.example.test.", Type: "A", TTL: 300, Records: []connector.Record{{Content: "192.0.2.10"}}},
		},
	}
	baseMutator := &fakeZoneMutator{
		fakeZoneReader: fakeZoneReader{zone: baseZone},
		created:        baseZone,
	}
	mutator := &fakeIndividualAndSettingsMutator{fakeRRsetMutator: &fakeRRsetMutator{fakeZoneMutator: baseMutator}}
	census := &dispatchRecorder{}
	service := newTestService(t, fakeServerReader{mutator: mutator}, Options{Dispatches: census})

	// Rejected input does not invalidate census.
	if _, err := service.CreateZone(t.Context(), actor, envID, serverID, ZoneCreateInput{Name: "", Kind: "Native"}); !errors.Is(err, ErrZoneInput) || len(census.effects) != 0 {
		t.Fatalf("invalid CreateZone() err = %v, calls = %v", err, census.effects)
	}

	created, err := service.CreateZone(t.Context(), actor, envID, serverID, ZoneCreateInput{Name: "example.test", Kind: "hosted", Settings: map[string][]string{"regions": {"eu"}}})
	if err != nil || created.Name != "example.test." || mutator.lastCreate.Name != "example.test." || !slices.Equal(mutator.lastCreate.Settings["regions"], []string{"eu"}) {
		t.Fatalf("create: %+v, %v", created, err)
	}
	updated, err := service.UpdateZone(t.Context(), actor, envID, serverID, "example.test.", testZoneContext, ZoneUpdateInput{Kind: "Native"})
	if err != nil || updated.Kind != "Native" || mutator.updates != 1 || mutator.lastUpdate.Kind != "Native" {
		t.Fatalf("update: %+v, %v, %d calls", updated, err, mutator.updates)
	}
	if _, err := service.PatchZoneSettings(t.Context(), actor, envID, serverID, "example.test.", testZoneContext, connector.ZoneSettingsPatch{Reset: []string{"soa_edit_api"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ReplaceRRset(t.Context(), actor, envID, serverID, "example.test.", setVersion(t, baseZone.RRsets[0]), RRsetReplaceInput{
		Name: "www.example.test.", Type: "A", TTL: 300, Records: []Record{{Content: "192.0.2.10"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := service.DeleteRRset(t.Context(), actor, envID, serverID, "example.test.", "www.example.test.", "A", setVersion(t, baseZone.RRsets[0])); err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateRecord(t.Context(), actor, envID, serverID, "example.test.", "create."+testZoneContext, connector.IndividualRecordInput{
		Name: "www.example.test.", Type: "A", TTL: 300, Content: "192.0.2.10",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.UpdateRecord(t.Context(), actor, envID, serverID, "example.test.", "rec-1", recordVersion(t, "rec-1"), connector.IndividualRecordInput{
		Name: "www.example.test.", Type: "A", TTL: 300, Content: "192.0.2.11",
	}); err != nil {
		t.Fatal(err)
	}
	if err := service.DeleteRecord(t.Context(), actor, envID, serverID, "example.test.", "rec-1", recordVersion(t, "rec-1")); err != nil {
		t.Fatal(err)
	}
	if err := service.DeleteZone(t.Context(), actor, envID, serverID, "example.test.", testZoneContext); err != nil || mutator.deletes != 1 {
		t.Fatalf("delete: %v, %d calls", err, mutator.deletes)
	}
	// DNSSEC update (and uncertain post-mutation readback) also invalidates DNS inventory.
	dnssecMutator := &fakeDNSSECMutator{fakeZoneMutator: baseMutator, status: connector.DNSSEC{Enabled: true}}
	dnssecService := newTestService(t, fakeServerReader{mutator: dnssecMutator}, Options{Dispatches: census})
	if status, err := dnssecService.UpdateDNSSEC(t.Context(), actor, envID, serverID, "example.test.", testZoneContext, true); err != nil || !status.Enabled || dnssecMutator.setCalls != 1 || !dnssecMutator.lastValue {
		t.Fatalf("signing update: %+v, %v, calls=%d", status, err, dnssecMutator.setCalls)
	}
	want := []db.DispatchEffect{
		db.CreateDispatch, db.MembershipDispatch, db.MembershipDispatch,
		db.CountDispatch, db.CountDispatch, db.CountDispatch, db.CountDispatch, db.CountDispatch,
		db.DeleteDispatch, db.SigningDispatch,
	}
	if !slices.Equal(census.effects, want) {
		t.Fatalf("dispatch effects %v, want %v", census.effects, want)
	}
	dnssecMutator.status = connector.DNSSEC{Enabled: false}
	if _, err := dnssecService.UpdateDNSSEC(t.Context(), actor, envID, serverID, "example.test.", testZoneContext, true); !errors.Is(err, ErrZoneMutationUncertain) || !census.uncertain {
		t.Fatalf("mismatched readback lost uncertainty: %v", err)
	}
	dnssecMutator.setErr = &connector.Error{Kind: connector.ErrValidation, StatusCode: 422}
	if _, err := dnssecService.UpdateDNSSEC(t.Context(), actor, envID, serverID, "example.test.", testZoneContext, true); !errors.Is(err, ErrZoneValidation) || census.uncertain {
		t.Fatalf("provider rejection treated as uncertain: %v", err)
	}
}
