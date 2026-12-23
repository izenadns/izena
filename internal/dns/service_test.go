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
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/server"
)

type fakeServerReader struct {
	reader interface {
		connector.ZoneReader
		connector.DNSSECReader
	}
	mutator       connector.ZoneMutator
	err           error
	ownerErr      error
	mutationCalls *int
	roles         map[string]authz.Relation
	roleErr       error
	roleCalls     *int
	listedZones   []server.Zone
	listErr       error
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

func (f fakeServerReader) PrepareZoneLifecycle(_ context.Context, _ authz.Principal, environmentID, serverID uuid.UUID, deleting bool) (server.ZoneLifecycle, error) {
	if f.ownerErr != nil {
		return server.ZoneLifecycle{}, f.ownerErr
	}
	client, err := f.mutationClient()
	result := server.ZoneLifecycle{Client: client}
	if err == nil && deleting {
		result.Registrations = []db.ServerRegistration{{EnvironmentID: environmentID, ID: serverID}}
		result.InvalidateGrantValidation = func(context.Context) error { return nil }
	}
	return result, err
}

func (f fakeServerReader) mutationClient() (connector.ZoneMutator, error) {
	if f.mutationCalls != nil {
		*f.mutationCalls++
	}
	return f.mutator, f.err
}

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

type fakeDNSSECReader struct {
	fakeZoneReader
	status connector.DNSSEC
}

func (f fakeDNSSECReader) GetDNSSEC(context.Context, string) (connector.DNSSEC, error) {
	return f.status, f.err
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
	rectifyCalls int
	notifyCalls  int
	axfrCalls    int
	actionErr    error
	blockAction  bool
}

func (f *fakeActionMutator) RectifyZone(ctx context.Context, _ string) error {
	f.rectifyCalls++
	if f.blockAction {
		<-ctx.Done()
		return &connector.Error{Kind: connector.ErrTimeout}
	}
	return f.actionErr
}

func (f *fakeActionMutator) NotifyZone(ctx context.Context, _ string) error {
	f.notifyCalls++
	if f.blockAction {
		<-ctx.Done()
		return &connector.Error{Kind: connector.ErrTimeout}
	}
	return f.actionErr
}

func (f *fakeActionMutator) AxfrZone(ctx context.Context, _ string) error {
	f.axfrCalls++
	if f.blockAction {
		<-ctx.Done()
		return &connector.Error{Kind: connector.ErrTimeout}
	}
	return f.actionErr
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

func TestGetZoneMapsCurrentRRsets(t *testing.T) {
	enabled := true
	service, err := newTestService(fakeServerReader{reader: fakeZoneReader{zone: connector.Zone{
		ID: "example.org.", Name: "example.org.", Kind: "primary",
		DNSSEC: &enabled,
		RRsets: []connector.RRset{{Name: "www.example.org.", Type: "A", TTL: 300, Records: []connector.Record{{Content: "192.0.2.1"}}}},
	}}, roles: map[string]authz.Relation{"example.org.": authz.RelationAdmin}}, Options{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	zone, err := service.GetZone(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", false)
	if err != nil {
		t.Fatalf("GetZone() error = %v", err)
	}
	if len(zone.RRsets) != 1 || len(zone.RRsets[0].Records) != 1 || zone.RRsets[0].Records[0].Content != "192.0.2.1" {
		t.Fatalf("zone = %+v", zone)
	}
	if zone.DNSSEC == nil || !*zone.DNSSEC {
		t.Fatal("zone lost upstream signing configuration")
	}
	if zone.Role != authz.RelationAdmin {
		t.Fatalf("zone role = %q; want admin", zone.Role)
	}
}

func TestGetDNSSECMapsCurrentStatus(t *testing.T) {
	active := true
	service, err := newTestService(fakeServerReader{reader: fakeDNSSECReader{status: connector.DNSSEC{Enabled: true, Active: &active}}}, Options{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	status, err := service.GetDNSSEC(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.")
	if err != nil || !status.Enabled || status.Active == nil || !*status.Active {
		t.Fatalf("GetDNSSEC() = %+v, %v", status, err)
	}
}

func TestGetDNSSECMapsUnsupportedProviderBehavior(t *testing.T) {
	service, err := newTestService(fakeServerReader{reader: fakeZoneReader{err: &connector.Error{Kind: connector.ErrUnsupported}}}, Options{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.GetDNSSEC(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.")
	if !errors.Is(err, ErrZoneUnsupported) {
		t.Fatalf("error = %v, want unsupported", err)
	}
}

func TestUpdateDNSSECReturnsReadbackStatus(t *testing.T) {
	mutator := &fakeDNSSECMutator{fakeZoneMutator: &fakeZoneMutator{}, status: connector.DNSSEC{Enabled: true}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	status, err := service.UpdateDNSSEC(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", true)
	if err != nil || !status.Enabled || mutator.setCalls != 1 || !mutator.lastValue {
		t.Fatalf("UpdateDNSSEC() = %+v, %v; mutator=%+v", status, err, mutator)
	}
}

func TestUpdateDNSSECRejectsMismatchedReadback(t *testing.T) {
	mutator := &fakeDNSSECMutator{fakeZoneMutator: &fakeZoneMutator{}, status: connector.DNSSEC{Enabled: false}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.UpdateDNSSEC(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", true)
	if !errors.Is(err, ErrZoneMutationUncertain) {
		t.Fatalf("error = %v, want mutation uncertainty", err)
	}
}

func TestUpdateDNSSECHonorsOverallOperationTimeout(t *testing.T) {
	mutator := &fakeDNSSECMutator{fakeZoneMutator: &fakeZoneMutator{}, blockSet: true}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{ActionTimeout: 10 * time.Millisecond})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.UpdateDNSSEC(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", true)
	if !errors.Is(err, ErrZoneMutationUncertain) || !errors.Is(err, ErrZoneTimeout) {
		t.Fatalf("error = %v, want uncertain timeout", err)
	}
}

func TestUpdateDNSSECMapsUnsupportedProviderBehavior(t *testing.T) {
	mutator := &fakeDNSSECMutator{fakeZoneMutator: &fakeZoneMutator{}, setErr: &connector.Error{Kind: connector.ErrUnsupported}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.UpdateDNSSEC(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", true)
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
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{ActionTimeout: 10 * time.Millisecond})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.RectifyZone(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.")
	if !errors.Is(err, ErrZoneMutationUncertain) || !errors.Is(err, ErrZoneTimeout) {
		t.Fatalf("error = %v, want uncertain timeout", err)
	}
}

func TestZoneActionsValidateApplicabilityAndInvokeOnce(t *testing.T) {
	tests := []struct {
		name       string
		kind       string
		action     connector.ZoneAction
		invoke     func(*Service, *fakeActionMutator) (ActionResult, error)
		wantCalls  func(*fakeActionMutator) int
		wantResult bool
	}{
		{name: "rectify hosted", kind: "hosted", action: connector.ActionRectify, invoke: func(s *Service, _ *fakeActionMutator) (ActionResult, error) {
			return s.RectifyZone(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.")
		}, wantCalls: func(f *fakeActionMutator) int { return f.rectifyCalls }, wantResult: true},
		{name: "notify hosted", kind: "hosted", action: connector.ActionNotify, invoke: func(s *Service, _ *fakeActionMutator) (ActionResult, error) {
			return s.NotifyZone(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.")
		}, wantCalls: func(f *fakeActionMutator) int { return f.notifyCalls }, wantResult: true},
		{name: "axfr transfer", kind: "transfer", action: connector.ActionAXFR, invoke: func(s *Service, _ *fakeActionMutator) (ActionResult, error) {
			return s.AxfrZone(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.")
		}, wantCalls: func(f *fakeActionMutator) int { return f.axfrCalls }, wantResult: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			zone := connector.Zone{ID: "example.org.", Name: "example.org.", Kind: test.kind, Capabilities: &connector.ZoneCapabilities{Actions: []connector.ZoneAction{test.action}}}
			mutator := &fakeActionMutator{fakeZoneMutator: &fakeZoneMutator{fakeZoneReader: fakeZoneReader{zone: zone}, metadataActions: []connector.ZoneAction{test.action}}}
			service, err := newTestService(fakeServerReader{mutator: mutator}, Options{})
			if err != nil {
				t.Fatalf("NewService() error = %v", err)
			}
			result, err := test.invoke(service, mutator)
			wantStatus := "completed"
			if strings.HasPrefix(test.name, "axfr") {
				wantStatus = "accepted"
			}
			if err != nil || !test.wantResult || result.Status != wantStatus || test.wantCalls(mutator) != 1 {
				t.Fatalf("action = %+v, error = %v, calls = %d", result, err, test.wantCalls(mutator))
			}
		})
	}
}

func TestAxfrZoneRejectsPrimaryBeforeOutboundAction(t *testing.T) {
	mutator := &fakeActionMutator{fakeZoneMutator: &fakeZoneMutator{fakeZoneReader: fakeZoneReader{zone: connector.Zone{ID: "example.org.", Name: "example.org.", Kind: "primary"}}}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.AxfrZone(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.")
	if !errors.Is(err, ErrZoneUnsupported) {
		t.Fatalf("error = %v, want unsupported", err)
	}
	if mutator.axfrCalls != 0 {
		t.Fatalf("axfr calls = %d, want zero", mutator.axfrCalls)
	}
}

func TestNotifyRejectsNativeBeforeOutboundAction(t *testing.T) {
	mutator := &fakeActionMutator{fakeZoneMutator: &fakeZoneMutator{fakeZoneReader: fakeZoneReader{zone: connector.Zone{ID: "example.org.", Name: "example.org.", Kind: "native"}}}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.NotifyZone(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.")
	if !errors.Is(err, ErrZoneUnsupported) {
		t.Fatalf("error = %v, want unsupported", err)
	}
	if mutator.notifyCalls != 0 {
		t.Fatalf("notify calls = %d, want zero", mutator.notifyCalls)
	}
}

func TestNotifyRejectsSecondaryBeforeOutboundAction(t *testing.T) {
	mutator := &fakeActionMutator{fakeZoneMutator: &fakeZoneMutator{fakeZoneReader: fakeZoneReader{zone: connector.Zone{ID: "example.org.", Name: "example.org.", Kind: "secondary"}}}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.NotifyZone(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.")
	if !errors.Is(err, ErrZoneUnsupported) {
		t.Fatalf("error = %v, want unsupported", err)
	}
	if mutator.notifyCalls != 0 {
		t.Fatalf("notify calls = %d, want zero", mutator.notifyCalls)
	}
}

func TestListZonesMapsServerValues(t *testing.T) {
	environmentID, serverID := uuid.New(), uuid.New()
	roleCalls := 0
	service, err := newTestService(fakeServerReader{
		listedZones: []server.Zone{{Zone: connector.Zone{ID: "example.org.", Name: "example.org.", Kind: "native"}, Role: authz.RelationOperator}},
		roleCalls:   &roleCalls,
	}, Options{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	values, err := service.ListZones(context.Background(), authz.User(uuid.New()), environmentID, serverID, connector.PageInput{})
	if err != nil {
		t.Fatalf("ListZones() error = %v", err)
	}
	if len(values.Items) != 1 || values.Items[0].ID != "example.org." || values.Items[0].Role != authz.RelationOperator || roleCalls != 0 {
		t.Fatalf("values = %+v, separate role reads = %d; want listed roles without another read", values, roleCalls)
	}
}

func TestListZonesPreservesResolvedRoles(t *testing.T) {
	roleCalls := 0
	service, err := newTestService(fakeServerReader{
		listedZones: []server.Zone{{Zone: connector.Zone{ID: "selected.example.", Name: "selected.example.", Kind: "native"}, Role: authz.RelationViewer}},
		roleErr:     authz.ErrAuthorizationStore, roleCalls: &roleCalls,
	}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	values, err := service.ListZones(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), connector.PageInput{})
	if err != nil || len(values.Items) != 1 || values.Items[0].ID != "selected.example." || values.Items[0].Role != authz.RelationViewer || roleCalls != 0 {
		t.Fatalf("ListZones() = %+v, %v, separate role reads=%d", values, err, roleCalls)
	}
}

func TestZoneReadsFailClosedWhenRoleProjectionIsUnavailable(t *testing.T) {
	service, err := newTestService(fakeServerReader{
		reader:  fakeZoneReader{zone: connector.Zone{ID: "selected.example."}},
		listErr: authz.ErrAuthorizationStore, roleErr: authz.ErrAuthorizationStore,
	}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	actor, environmentID, serverID := authz.User(uuid.New()), uuid.New(), uuid.New()
	if zones, err := service.ListZones(t.Context(), actor, environmentID, serverID, connector.PageInput{}); !errors.Is(err, ErrZoneDependency) || zones.Items != nil {
		t.Fatalf("ListZones() = %+v, %v; want dependency failure without data", zones, err)
	}
	if zone, err := service.GetZone(t.Context(), actor, environmentID, serverID, "selected.example.", false); !errors.Is(err, ErrZoneDependency) || zone.ID != "" {
		t.Fatalf("GetZone() = %+v, %v; want dependency failure without data", zone, err)
	}
}

func TestListZonesMapsServerAuthorizationFailure(t *testing.T) {
	service, err := newTestService(fakeServerReader{listErr: authz.ErrNotFound}, Options{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.ListZones(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), connector.PageInput{})
	if !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("error = %v, want server not found", err)
	}
}

func TestListZonesMapsUpstreamFailures(t *testing.T) {
	for _, test := range []struct {
		name string
		kind error
		want error
	}{
		{name: "timeout", kind: connector.ErrTimeout, want: ErrZoneTimeout},
		{name: "authentication", kind: connector.ErrAuthentication, want: ErrZoneAuthentication},
		{name: "malformed", kind: connector.ErrMalformed, want: ErrZoneMalformed},
		{name: "validation", kind: connector.ErrValidation, want: ErrZoneValidation},
	} {
		t.Run(test.name, func(t *testing.T) {
			upstream := &connector.Error{Kind: test.kind}
			if errors.Is(test.kind, connector.ErrValidation) {
				upstream.Detail = "Provider rejected the zone query"
			}
			service, err := newTestService(fakeServerReader{listErr: upstream}, Options{})
			if err != nil {
				t.Fatal(err)
			}
			values, err := service.ListZones(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), connector.PageInput{})
			if !errors.Is(err, test.want) || values.Items != nil {
				t.Fatalf("ListZones() = %+v, %v; want %v without data", values, err, test.want)
			}
			if diagnostic := ErrorDetail(err); diagnostic != upstream.Detail {
				t.Fatalf("diagnostic = %q, want %q", diagnostic, upstream.Detail)
			}
		})
	}
}

func TestListZonesPreservesAuthorizationAndServerFailures(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want error
	}{
		{name: "forbidden", err: authz.ErrForbidden, want: authz.ErrForbidden},
		{name: "hidden", err: authz.ErrNotFound, want: ErrServerNotFound},
		{name: "missing server", err: server.ErrServerNotFound, want: ErrServerNotFound},
		{name: "credential", err: server.ErrServerCredential, want: ErrZoneDependency},
		{name: "authorization unavailable", err: authz.ErrAuthorizationStore, want: ErrZoneDependency},
		{name: "upstream timeout", err: &connector.Error{Kind: connector.ErrTimeout}, want: ErrZoneTimeout},
		{name: "malformed upstream", err: &connector.Error{Kind: connector.ErrMalformed}, want: ErrZoneMalformed},
	} {
		t.Run(test.name, func(t *testing.T) {
			service, err := newTestService(fakeServerReader{listErr: test.err}, Options{})
			if err != nil {
				t.Fatal(err)
			}
			values, err := service.ListZones(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), connector.PageInput{})
			if !errors.Is(err, test.want) || values.Items != nil {
				t.Fatalf("ListZones() = %+v, %v; want %v without data", values, err, test.want)
			}
		})
	}
}

func TestZoneMutationsPreserveAuthorizationAndServerFailures(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want error
	}{
		{name: "forbidden", err: authz.ErrForbidden, want: authz.ErrForbidden},
		{name: "hidden", err: authz.ErrNotFound, want: ErrServerNotFound},
		{name: "missing server", err: server.ErrServerNotFound, want: ErrServerNotFound},
		{name: "credential", err: server.ErrServerCredential, want: ErrZoneDependency},
		{name: "authorization unavailable", err: authz.ErrAuthorizationStore, want: ErrZoneDependency},
	} {
		for _, administration := range []bool{false, true} {
			operation := "delete rrset"
			if administration {
				operation = "update dnssec"
			}
			t.Run(test.name+"/"+operation, func(t *testing.T) {
				service, err := newTestService(fakeServerReader{err: test.err}, Options{})
				if err != nil {
					t.Fatal(err)
				}
				actor, environmentID, serverID := authz.User(uuid.New()), uuid.New(), uuid.New()
				if administration {
					_, err = service.UpdateDNSSEC(t.Context(), actor, environmentID, serverID, "example.org.", true)
				} else {
					err = service.DeleteRRset(t.Context(), actor, environmentID, serverID, "example.org.", "www.example.org.", "A", setVersion(t, testSet()))
				}
				if !errors.Is(err, test.want) {
					t.Fatalf("%s error = %v, want %v", operation, err, test.want)
				}
			})
		}
	}
}

func TestCreateUpdateAndDeleteZoneUseMutationBoundary(t *testing.T) {
	mutator := &fakeZoneMutator{created: connector.Zone{ID: "example.org.", Name: "example.org.", Kind: "hosted"}, fakeZoneReader: fakeZoneReader{zone: connector.Zone{ID: "example.org.", Name: "example.org.", Kind: "managed"}}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	created, err := service.CreateZone(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), ZoneCreateInput{Name: "example.org", Kind: "hosted", Settings: map[string][]string{"regions": {"eu"}}})
	if err != nil || created.Name != "example.org." || mutator.lastCreate.Name != "example.org." || !slices.Equal(mutator.lastCreate.Settings["regions"], []string{"eu"}) {
		t.Fatalf("CreateZone() = %+v, %v", created, err)
	}
	kind := "managed"
	updated, err := service.UpdateZone(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", ZoneUpdateInput{Kind: kind})
	if err != nil || updated.Kind != "managed" || mutator.updates != 1 {
		t.Fatalf("UpdateZone() = %+v, %v; calls=%d", updated, err, mutator.updates)
	}
	if mutator.lastUpdate.Kind != "managed" {
		t.Fatalf("update input = %+v, want only kind", mutator.lastUpdate)
	}
	if err := service.DeleteZone(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org."); err != nil || mutator.deletes != 1 {
		t.Fatalf("DeleteZone() error = %v; calls=%d", err, mutator.deletes)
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
			service, err := newTestService(fakeServerReader{mutator: mutator}, Options{})
			if err != nil {
				t.Fatalf("NewService() error = %v", err)
			}
			kind := "native"
			_, err = service.UpdateZone(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", ZoneUpdateInput{Kind: kind})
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
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.CreateZone(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), ZoneCreateInput{Name: "example.org.", Kind: "native"})
	if !errors.Is(err, ErrZoneConflict) {
		t.Fatalf("error = %v, want zone conflict", err)
	}
}

func TestDeleteZoneDoesNotCallMutationWhenServerIsUnauthorized(t *testing.T) {
	mutator := &fakeZoneMutator{}
	service, err := newTestService(fakeServerReader{mutator: mutator, err: authz.ErrNotFound}, Options{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	err = service.DeleteZone(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.")
	if !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("error = %v, want server not found", err)
	}
	if mutator.deletes != 0 {
		t.Fatalf("delete calls = %d, want zero", mutator.deletes)
	}
}
func TestDeleteZoneReportsUncertainOutcomeOnTimeout(t *testing.T) {
	mutator := &fakeZoneMutator{deleteErr: &connector.Error{Kind: connector.ErrTimeout}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	err = service.DeleteZone(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.")
	if !errors.Is(err, ErrZoneMutationUncertain) || !errors.Is(err, ErrZoneTimeout) {
		t.Fatalf("error = %v, want uncertain timeout", err)
	}
}

func TestRejectedZoneDeleteLeavesOnlyUnrelatedGrants(t *testing.T) {
	environmentID, serverID := uuid.New(), uuid.New()
	selected := authz.Relationship{Principal: authz.User(uuid.New()), Relation: authz.RelationViewer, Resource: authz.Zone(environmentID, authz.ZoneTarget{ServerID: serverID, ZoneID: "same.example."})}
	operator := selected
	operator.Principal, operator.Relation = authz.User(uuid.New()), authz.RelationOperator
	other := selected
	other.Resource.ServerID = uuid.New()
	cleaner := &fakeZoneGrantCleaner{grants: []authz.Relationship{selected, operator, other}}
	mutator := &fakeZoneMutator{deleteErr: &connector.Error{Kind: connector.ErrAuthentication, StatusCode: 403}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{ZoneGrantCleaner: cleaner})
	if err != nil {
		t.Fatal(err)
	}
	err = service.DeleteZone(context.Background(), authz.User(uuid.New()), environmentID, serverID, selected.Resource.ZoneID)
	if !errors.Is(err, ErrZoneAuthentication) || !errors.Is(err, ErrZoneGrantsRemoved) || len(cleaner.grants) != 1 || cleaner.grants[0] != other || mutator.deletes != 1 {
		t.Fatalf("failed deletion restored grants: err=%v grants=%+v deletes=%d", err, cleaner.grants, mutator.deletes)
	}
}

func TestStoppedDeletionReportsOnlyActualGrantRemovals(t *testing.T) {
	env, server := uuid.New(), uuid.New()
	resource := authz.Zone(env, authz.ZoneTarget{ServerID: server, ZoneID: "example.org."})
	cleaner := &fakeZoneGrantCleaner{grants: []authz.Relationship{{Resource: resource}}}
	mutator := &fakeZoneMutator{}
	s, err := newTestService(fakeServerReader{mutator: mutator}, Options{ZoneGrantCleaner: cleaner, Dispatches: &dnsCensusRecorder{sendErr: context.DeadlineExceeded}})
	if err != nil {
		t.Fatal(err)
	}
	for _, removed := range []bool{true, false} {
		err = s.DeleteZone(t.Context(), authz.User(uuid.New()), env, server, "example.org.")
		if !errors.Is(err, ErrNotDispatched) || errors.Is(err, ErrZoneGrantsRemoved) != removed || mutator.deletes != 0 {
			t.Fatalf("removed=%t, result=%v, sends=%d", removed, err, mutator.deletes)
		}
	}
}

func TestDeleteZoneRevokesSelectedZoneGrants(t *testing.T) {
	mutator := &fakeZoneMutator{}
	cleaner := &fakeZoneGrantCleaner{}
	environmentID, serverID := uuid.New(), uuid.New()
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{ZoneGrantCleaner: cleaner})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	if err := service.DeleteZone(context.Background(), authz.User(uuid.New()), environmentID, serverID, "example.org."); err != nil {
		t.Fatalf("DeleteZone() error = %v", err)
	}
	want := authz.Zone(environmentID, authz.ZoneTarget{ServerID: serverID, ZoneID: "example.org."})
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
			service, err := newTestService(fakeServerReader{mutator: mutator}, Options{ZoneGrantCleaner: cleaner})
			if err != nil {
				t.Fatal(err)
			}
			err = service.DeleteZone(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.")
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
	census := &dnsCensusRecorder{}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{ZoneGrantCleaner: cleaner, Dispatches: census})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	if err := service.DeleteZone(context.Background(), authz.User(uuid.New()), environmentID, serverID, "example.org."); !errors.Is(err, ErrZoneDependency) {
		t.Fatalf("first DeleteZone() error = %v, want dependency error", err)
	}
	if mutator.deletes != 0 || len(census.dnsCalls) != 0 {
		t.Fatal("grant cleanup failure triggered a delete or an inventory refresh")
	}
	cleaner.err = nil
	if err := service.DeleteZone(context.Background(), authz.User(uuid.New()), environmentID, serverID, "example.org."); err != nil {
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
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{ZoneGrantCleaner: cleaner})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	if err := service.DeleteZone(context.Background(), authz.User(uuid.New()), environmentID, serverID, "example.org."); err != nil {
		t.Fatalf("DeleteZone() error = %v, want nil for already absent zone", err)
	}
	if cleaner.calls != 1 {
		t.Fatalf("cleanup calls = %d, want one", cleaner.calls)
	}
}

func TestReplaceRRsetValidatesBeforeServerMutation(t *testing.T) {
	calls := 0
	service, err := newTestService(fakeServerReader{mutationCalls: &calls}, Options{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.ReplaceRRset(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", setVersion(t, testSet()), RRsetReplaceInput{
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
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	value, err := service.ReplaceRRset(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", setVersion(t, mutator.zone.RRsets[0]), RRsetReplaceInput{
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
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.ReplaceRRset(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", setVersion(t, testSet()), RRsetReplaceInput{
		Name: "www.example.org.", Type: "A", TTL: 300, Records: []Record{{Content: "192.0.2.1"}},
	})
	if !errors.Is(err, ErrZoneMutationUncertain) || !errors.Is(err, ErrZoneTimeout) {
		t.Fatalf("ReplaceRRset() error = %v, want uncertain timeout", err)
	}
}

func TestDeleteRRsetValidatesBeforeServerMutation(t *testing.T) {
	calls := 0
	service, err := newTestService(fakeServerReader{mutationCalls: &calls}, Options{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	err = service.DeleteRRset(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", "", "A", setVersion(t, testSet()))
	if !errors.Is(err, ErrZoneInput) {
		t.Fatalf("DeleteRRset() error = %v, want ErrZoneInput", err)
	}
	if calls != 0 {
		t.Fatalf("mutation client calls = %d, want zero", calls)
	}
}

func TestDeleteRRsetUsesCanonicalIdentity(t *testing.T) {
	mutator := &fakeRRsetMutator{fakeZoneMutator: testZoneMutator()}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	if err := service.DeleteRRset(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", "www.example.org", "a", setVersion(t, testSet())); err != nil {
		t.Fatalf("DeleteRRset() error = %v", err)
	}
	if mutator.deleteName != "www.example.org." || mutator.deleteType != "A" {
		t.Fatalf("delete identity = %q/%q", mutator.deleteName, mutator.deleteType)
	}
}

func TestDeleteRRsetReportsUncertainOutcomeOnTimeout(t *testing.T) {
	mutator := &fakeRRsetMutator{fakeZoneMutator: testZoneMutator(), deleteErr: &connector.Error{Kind: connector.ErrTimeout}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	err = service.DeleteRRset(context.Background(), authz.User(uuid.New()), uuid.New(), uuid.New(), "example.org.", "www.example.org.", "A", setVersion(t, testSet()))
	if !errors.Is(err, ErrZoneMutationUncertain) || !errors.Is(err, ErrZoneTimeout) {
		t.Fatalf("DeleteRRset() error = %v, want uncertain timeout", err)
	}
}

func (fakeServerReader) GetZoneSettings(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.ZoneSettings, error) {
	return connector.ZoneSettings{}, connector.ErrUnsupported
}

func (f fakeServerReader) GetDNSSEC(ctx context.Context, _ authz.Principal, _, _ uuid.UUID, zoneID string) (connector.DNSSEC, error) {
	if f.err != nil {
		return connector.DNSSEC{}, f.err
	}
	return f.reader.GetDNSSEC(ctx, zoneID)
}
func (f fakeServerReader) ClientForZoneMutation(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.ZoneMutator, error) {
	return f.mutationClient()
}
func (f fakeServerReader) ClientForZoneAdministration(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.ZoneMutator, error) {
	return f.mutationClient()
}
func (f fakeServerReader) ListZones(context.Context, authz.Principal, uuid.UUID, uuid.UUID, connector.PageInput) (server.ZonePage, error) {
	return server.ZonePage{Items: f.listedZones}, f.listErr
}

func (f fakeServerReader) GetZoneMetadata(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (server.Zone, error) {
	return f.GetZone(ctx, actor, environmentID, serverID, zoneID, false)
}

func (f fakeServerReader) GetZone(ctx context.Context, _ authz.Principal, _, _ uuid.UUID, zoneID string, _ bool) (server.Zone, error) {
	if f.roleCalls != nil {
		*f.roleCalls++
	}
	if err := errors.Join(f.err, f.roleErr); err != nil {
		return server.Zone{}, err
	}
	zone, err := f.reader.GetZone(ctx, zoneID)
	return server.Zone{Zone: zone, Role: f.roles[zoneID]}, err
}

func newTestService(servers serverClientProvider, opts Options) (*Service, error) {
	if opts.Dispatches == nil {
		opts.Dispatches = &dnsCensusRecorder{}
	}
	if opts.Audit == nil {
		writer, err := audit.NewWriter(&auditMemoryStore{})
		if err != nil {
			return nil, err
		}
		opts.Audit = writer
	}
	if opts.ZoneGrantCleaner == nil {
		opts.ZoneGrantCleaner = &fakeZoneGrantCleaner{}
	}
	return NewService(servers, opts)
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

func (fakeServerReader) WithZoneWrite(ctx context.Context, _ authz.Principal, _, _ uuid.UUID, _ string, _ authz.Relation, run func(context.Context, server.WriteTarget) error) error {
	return run(locking.WithMutationLock(ctx), server.WriteTarget{Binding: testZoneContext})
}
func (fakeServerReader) InvalidateZoneReads(context.Context, uuid.UUID, string) {}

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

type dnsCensusRecorder struct {
	sendErr       error
	metadataCalls int
	maintenance   bool
	dnsCalls      []uuid.UUID
	lastServer    uuid.UUID
}

func (r *dnsCensusRecorder) BeginDNSDispatch(_ context.Context, _, serverID uuid.UUID, kind db.DispatchKind, _ string) error {
	r.lastServer = serverID
	r.maintenance = kind == db.MaintenanceDispatch
	return nil
}

func (r *dnsCensusRecorder) SendDNSDeletion(context.Context, uuid.UUID) error { return r.sendErr }

func (r *dnsCensusRecorder) FinishDNSDispatch(ctx context.Context, _ uuid.UUID, outcome db.DispatchOutcome, finalize func(context.Context) error) error {
	if r.maintenance || outcome == db.DispatchRejected {
		r.metadataCalls++
	} else {
		r.dnsCalls = append(r.dnsCalls, r.lastServer)
	}
	return finalize(ctx)
}

type fakeIndividualAndSettingsMutator struct {
	*fakeRRsetMutator
	settings connector.ZoneSettings
}

func (f *fakeIndividualAndSettingsMutator) PatchZoneSettings(context.Context, string, connector.ZoneSettingsPatch) error {
	return nil
}

func (f *fakeIndividualAndSettingsMutator) GetZoneSettings(context.Context, string) (connector.ZoneSettings, error) {
	return f.settings, nil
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

func TestDNSMutationsInvalidateCensusOnWriteAndUncertainOutcome(t *testing.T) {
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
		fakeZoneReader:  fakeZoneReader{zone: baseZone},
		created:         baseZone,
		metadataActions: []connector.ZoneAction{connector.ActionRectify, connector.ActionNotify, connector.ActionAXFR},
	}
	mutator := &fakeIndividualAndSettingsMutator{fakeRRsetMutator: &fakeRRsetMutator{fakeZoneMutator: baseMutator}}
	census := &dnsCensusRecorder{}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Dispatches: census})
	if err != nil {
		t.Fatal(err)
	}

	// Rejected input does not invalidate census.
	if _, err := service.CreateZone(t.Context(), actor, envID, serverID, ZoneCreateInput{Name: "", Kind: "Native"}); !errors.Is(err, ErrZoneInput) || len(census.dnsCalls) != 0 {
		t.Fatalf("invalid CreateZone() err = %v, calls = %v", err, census.dnsCalls)
	}

	if _, err := service.CreateZone(t.Context(), actor, envID, serverID, ZoneCreateInput{Name: "example.test.", Kind: "Native"}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.UpdateZone(t.Context(), actor, envID, serverID, "example.test.", ZoneUpdateInput{Kind: "Native"}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.PatchZoneSettings(t.Context(), actor, envID, serverID, "example.test.", connector.ZoneSettingsPatch{Reset: []string{"soa_edit_api"}}); err != nil {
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
	if _, err := service.AxfrZone(t.Context(), actor, envID, serverID, "example.test."); err != nil {
		t.Fatal(err)
	}
	if err := service.DeleteZone(t.Context(), actor, envID, serverID, "example.test."); err != nil {
		t.Fatal(err)
	}
	if len(census.dnsCalls) != 10 {
		t.Fatalf("dnsCalls len = %d, want 10", len(census.dnsCalls))
	}

	// Rectify and Notify only touch audit metadata, not DNS inventory.
	if _, err := service.RectifyZone(t.Context(), actor, envID, serverID, "example.test."); err != nil {
		t.Fatal(err)
	}
	if _, err := service.NotifyZone(t.Context(), actor, envID, serverID, "example.test."); err != nil {
		t.Fatal(err)
	}
	if census.metadataCalls != 2 || len(census.dnsCalls) != 10 {
		t.Fatalf("after actions: metadataCalls=%d dnsCalls=%d", census.metadataCalls, len(census.dnsCalls))
	}

	// DNSSEC update (and uncertain post-mutation readback) also invalidates DNS inventory.
	dnssecMutator := &fakeDNSSECMutator{fakeZoneMutator: baseMutator, status: connector.DNSSEC{Enabled: true}}
	dnssecService, err := newTestService(fakeServerReader{mutator: dnssecMutator}, Options{Dispatches: census})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dnssecService.UpdateDNSSEC(t.Context(), actor, envID, serverID, "example.test.", true); err != nil || len(census.dnsCalls) != 11 {
		t.Fatalf("UpdateDNSSEC() err = %v, dnsCalls = %d", err, len(census.dnsCalls))
	}
	dnssecMutator.status = connector.DNSSEC{Enabled: false}
	if _, err := dnssecService.UpdateDNSSEC(t.Context(), actor, envID, serverID, "example.test.", true); !errors.Is(err, ErrZoneMutationUncertain) || len(census.dnsCalls) != 12 {
		t.Fatalf("uncertain UpdateDNSSEC() err = %v, dnsCalls = %d, want 12", err, len(census.dnsCalls))
	}

	// Rejected upstream write persists a failed audit event and invalidates metadata without querying DNS inventory.
	dnssecMutator.setErr = &connector.Error{Kind: connector.ErrValidation, StatusCode: 422, Detail: "invalid DNSSEC configuration"}
	if _, err := dnssecService.UpdateDNSSEC(t.Context(), actor, envID, serverID, "example.test.", true); !errors.Is(err, ErrZoneValidation) || census.metadataCalls != 3 || len(census.dnsCalls) != 12 {
		t.Fatalf("rejected UpdateDNSSEC() err = %v, metadataCalls = %d (want 3), dnsCalls = %d (want 12)", err, census.metadataCalls, len(census.dnsCalls))
	}
}
