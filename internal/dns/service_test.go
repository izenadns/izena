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
	"github.com/izenadns/izena/internal/server"
)

type fakeServerReader struct {
	reader interface {
		connector.ZoneReader
		connector.DNSSECReader
	}
	mutator       connector.ZoneMutator
	err           error
	mutationCalls *int
	roles         map[string]authz.Relation
	roleErr       error
	roleCalls     *int
	listedZones   []server.Zone
	listErr       error
}

type fakeZoneGrantCleaner struct {
	calls         int
	environmentID string
	serverID      string
	zoneID        string
	err           error
	grants        []authz.Relationship
}

type fakeDNSLocker struct {
	calls int
}

func (f *fakeDNSLocker) Lock(ctx context.Context, operation func(context.Context) error) error {
	f.calls++
	return operation(ctx)
}

func (f *fakeZoneGrantCleaner) DeleteZoneGrants(_ context.Context, zoneID string, registrations ...authz.ServerRegistration) error {
	f.calls++
	f.environmentID = registrations[0].EnvironmentID
	f.serverID = registrations[0].ServerID
	f.zoneID = zoneID
	if f.err != nil {
		return f.err
	}
	f.grants = slices.DeleteFunc(f.grants, func(grant authz.Relationship) bool {
		return grant.ZoneID == zoneID && slices.Contains(registrations, authz.ServerRegistration{
			EnvironmentID: grant.EnvironmentID, ServerID: grant.ServerID,
		})
	})
	return nil
}

func (f fakeServerReader) ClientForMutation(context.Context, authz.Principal, uuid.UUID, uuid.UUID) (connector.ZoneMutator, error) {
	if f.mutationCalls != nil {
		*f.mutationCalls++
	}
	return f.mutator, f.err
}

func (f fakeServerReader) ZoneRegistrations(_ context.Context, environmentID, serverID uuid.UUID) ([]authz.ServerRegistration, error) {
	return []authz.ServerRegistration{{EnvironmentID: environmentID.String(), ServerID: serverID.String()}}, nil
}

type fakeZoneReader struct {
	zone connector.Zone
	err  error
}

func (f fakeZoneReader) ListZonesPage(context.Context, connector.PageInput) (connector.Page[connector.ZoneMetadata], error) {
	return connector.Page[connector.ZoneMetadata]{}, f.err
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
	return connector.ZoneMetadata{ID: zone.ID, Name: zone.Name, Kind: zone.Kind, Serial: zone.Serial, Actions: f.metadataActions}, nil
}

type fakeRRsetMutator struct {
	*fakeZoneMutator
	replaceErr   error
	replaceInput connector.RRsetReplaceInput
	deleteErr    error
	deleteName   string
	deleteType   string
}

func (f *fakeRRsetMutator) ReplaceRRset(_ context.Context, _ string, input connector.RRsetReplaceInput) error {
	f.replaceInput = input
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
	}}, roles: map[string]authz.Relation{"example.org.": authz.RelationAdmin}}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	zone, err := service.GetZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.")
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
	service, err := newTestService(fakeServerReader{reader: fakeDNSSECReader{status: connector.DNSSEC{Enabled: true, Active: &active}}}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	status, err := service.GetDNSSEC(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.")
	if err != nil || !status.Enabled || status.Active == nil || !*status.Active {
		t.Fatalf("GetDNSSEC() = %+v, %v", status, err)
	}
}

func TestGetDNSSECMapsUnsupportedPowerDNSBehavior(t *testing.T) {
	service, err := newTestService(fakeServerReader{reader: fakeZoneReader{err: &connector.Error{Kind: connector.ErrUnsupported}}}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.GetDNSSEC(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.")
	if !errors.Is(err, ErrZoneUnsupported) {
		t.Fatalf("error = %v, want unsupported", err)
	}
}

func TestUpdateDNSSECReturnsReadbackStatus(t *testing.T) {
	mutator := &fakeDNSSECMutator{fakeZoneMutator: &fakeZoneMutator{}, status: connector.DNSSEC{Enabled: true}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	status, err := service.UpdateDNSSEC(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.", true)
	if err != nil || !status.Enabled || mutator.setCalls != 1 || !mutator.lastValue {
		t.Fatalf("UpdateDNSSEC() = %+v, %v; mutator=%+v", status, err, mutator)
	}
}

func TestUpdateDNSSECRejectsMismatchedReadback(t *testing.T) {
	mutator := &fakeDNSSECMutator{fakeZoneMutator: &fakeZoneMutator{}, status: connector.DNSSEC{Enabled: false}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.UpdateDNSSEC(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.", true)
	if !errors.Is(err, ErrZoneMutationUncertain) {
		t.Fatalf("error = %v, want mutation uncertainty", err)
	}
}

func TestUpdateDNSSECHonorsOverallOperationTimeout(t *testing.T) {
	mutator := &fakeDNSSECMutator{fakeZoneMutator: &fakeZoneMutator{}, blockSet: true}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}, ActionTimeout: 10 * time.Millisecond})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.UpdateDNSSEC(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.", true)
	if !errors.Is(err, ErrZoneMutationUncertain) || !errors.Is(err, ErrZoneTimeout) {
		t.Fatalf("error = %v, want uncertain timeout", err)
	}
}

func TestUpdateDNSSECMapsUnsupportedPowerDNSBehavior(t *testing.T) {
	mutator := &fakeDNSSECMutator{fakeZoneMutator: &fakeZoneMutator{}, setErr: &connector.Error{Kind: connector.ErrUnsupported}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.UpdateDNSSEC(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.", true)
	if !errors.Is(err, ErrZoneUnsupported) {
		t.Fatalf("error = %v, want unsupported", err)
	}
	if mutator.updates != 0 {
		t.Fatalf("zone updates = %d, want zero", mutator.updates)
	}
}

func TestZoneActionHonorsOverallActionTimeout(t *testing.T) {
	mutator := &fakeActionMutator{
		fakeZoneMutator: &fakeZoneMutator{fakeZoneReader: fakeZoneReader{zone: connector.Zone{ID: "example.org.", Name: "example.org.", Kind: "hosted", Capabilities: &connector.ZoneCapabilities{Actions: []connector.ZoneAction{connector.ActionRectify}}}}, metadataActions: []connector.ZoneAction{connector.ActionRectify}},
		blockAction:     true,
	}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}, ActionTimeout: 10 * time.Millisecond})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.RectifyZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.")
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
			return s.RectifyZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.")
		}, wantCalls: func(f *fakeActionMutator) int { return f.rectifyCalls }, wantResult: true},
		{name: "notify hosted", kind: "hosted", action: connector.ActionNotify, invoke: func(s *Service, _ *fakeActionMutator) (ActionResult, error) {
			return s.NotifyZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.")
		}, wantCalls: func(f *fakeActionMutator) int { return f.notifyCalls }, wantResult: true},
		{name: "axfr transfer", kind: "transfer", action: connector.ActionAXFR, invoke: func(s *Service, _ *fakeActionMutator) (ActionResult, error) {
			return s.AxfrZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.")
		}, wantCalls: func(f *fakeActionMutator) int { return f.axfrCalls }, wantResult: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			zone := connector.Zone{ID: "example.org.", Name: "example.org.", Kind: test.kind, Capabilities: &connector.ZoneCapabilities{Actions: []connector.ZoneAction{test.action}}}
			mutator := &fakeActionMutator{fakeZoneMutator: &fakeZoneMutator{fakeZoneReader: fakeZoneReader{zone: zone}, metadataActions: []connector.ZoneAction{test.action}}}
			service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}})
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
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.AxfrZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.")
	if !errors.Is(err, ErrZoneUnsupported) {
		t.Fatalf("error = %v, want unsupported", err)
	}
	if mutator.axfrCalls != 0 {
		t.Fatalf("axfr calls = %d, want zero", mutator.axfrCalls)
	}
}

func TestNotifyRejectsNativeBeforeOutboundAction(t *testing.T) {
	mutator := &fakeActionMutator{fakeZoneMutator: &fakeZoneMutator{fakeZoneReader: fakeZoneReader{zone: connector.Zone{ID: "example.org.", Name: "example.org.", Kind: "native"}}}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.NotifyZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.")
	if !errors.Is(err, ErrZoneUnsupported) {
		t.Fatalf("error = %v, want unsupported", err)
	}
	if mutator.notifyCalls != 0 {
		t.Fatalf("notify calls = %d, want zero", mutator.notifyCalls)
	}
}

func TestNotifyRejectsSecondaryBeforeOutboundAction(t *testing.T) {
	mutator := &fakeActionMutator{fakeZoneMutator: &fakeZoneMutator{fakeZoneReader: fakeZoneReader{zone: connector.Zone{ID: "example.org.", Name: "example.org.", Kind: "secondary"}}}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.NotifyZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.")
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
	}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	values, err := testZoneItems(service, context.Background(), authz.User(uuid.NewString()), environmentID, serverID)
	if err != nil {
		t.Fatalf("ListZones() error = %v", err)
	}
	if len(values) != 1 || values[0].ID != "example.org." || values[0].Role != authz.RelationOperator || roleCalls != 0 {
		t.Fatalf("values = %+v, separate role reads = %d; want listed roles without another read", values, roleCalls)
	}
}

func TestListZonesPreservesResolvedRoles(t *testing.T) {
	roleCalls := 0
	service, err := newTestService(fakeServerReader{
		listedZones: []server.Zone{{Zone: connector.Zone{ID: "selected.example.", Name: "selected.example.", Kind: "native"}, Role: authz.RelationViewer}},
		roleErr:     authz.ErrAuthorizationUnavailable, roleCalls: &roleCalls,
	}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatal(err)
	}
	values, err := testZoneItems(service, t.Context(), authz.User("reader"), uuid.New(), uuid.New())
	if err != nil || len(values) != 1 || values[0].ID != "selected.example." || values[0].Role != authz.RelationViewer || roleCalls != 0 {
		t.Fatalf("ListZones() = %+v, %v, separate role reads=%d", values, err, roleCalls)
	}
}

func TestZoneReadsFailClosedWhenRoleProjectionIsUnavailable(t *testing.T) {
	service, err := newTestService(fakeServerReader{
		reader:  fakeZoneReader{zone: connector.Zone{ID: "selected.example."}},
		listErr: authz.ErrAuthorizationUnavailable, roleErr: authz.ErrAuthorizationUnavailable,
	}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatal(err)
	}
	actor, environmentID, serverID := authz.User("reader"), uuid.New(), uuid.New()
	if zones, err := testZoneItems(service, t.Context(), actor, environmentID, serverID); !errors.Is(err, ErrZoneDependency) || zones != nil {
		t.Fatalf("ListZones() = %+v, %v; want dependency failure without data", zones, err)
	}
	if zone, err := service.GetZone(t.Context(), actor, environmentID, serverID, "selected.example."); !errors.Is(err, ErrZoneDependency) || zone.ID != "" {
		t.Fatalf("GetZone() = %+v, %v; want dependency failure without data", zone, err)
	}
}

func TestListZonesMapsServerAuthorizationFailure(t *testing.T) {
	service, err := newTestService(fakeServerReader{listErr: authz.ErrNotFound}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = testZoneItems(service, context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New())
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
				upstream.Detail = "PowerDNS rejected the zone query"
			}
			service, err := newTestService(fakeServerReader{listErr: upstream}, Options{Authorizer: allowDNSAuthorizer{}})
			if err != nil {
				t.Fatal(err)
			}
			values, err := testZoneItems(service, t.Context(), authz.User(uuid.NewString()), uuid.New(), uuid.New())
			if !errors.Is(err, test.want) || values != nil {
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
		{name: "authorization unavailable", err: authz.ErrAuthorizationUnavailable, want: ErrZoneDependency},
		{name: "upstream timeout", err: &connector.Error{Kind: connector.ErrTimeout}, want: ErrZoneTimeout},
		{name: "malformed upstream", err: &connector.Error{Kind: connector.ErrMalformed}, want: ErrZoneMalformed},
	} {
		t.Run(test.name, func(t *testing.T) {
			service, err := newTestService(fakeServerReader{listErr: test.err}, Options{Authorizer: allowDNSAuthorizer{}})
			if err != nil {
				t.Fatal(err)
			}
			values, err := testZoneItems(service, t.Context(), authz.User(uuid.NewString()), uuid.New(), uuid.New())
			if !errors.Is(err, test.want) || values != nil {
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
		{name: "authorization unavailable", err: authz.ErrAuthorizationUnavailable, want: ErrZoneDependency},
	} {
		for _, administration := range []bool{false, true} {
			operation := "delete rrset"
			if administration {
				operation = "update dnssec"
			}
			t.Run(test.name+"/"+operation, func(t *testing.T) {
				service, err := newTestService(fakeServerReader{err: test.err}, Options{Authorizer: allowDNSAuthorizer{}})
				if err != nil {
					t.Fatal(err)
				}
				actor, environmentID, serverID := authz.User(uuid.NewString()), uuid.New(), uuid.New()
				if administration {
					_, err = service.UpdateDNSSEC(t.Context(), actor, environmentID, serverID, "example.org.", true)
				} else {
					err = service.DeleteRRset(t.Context(), actor, environmentID, serverID, "example.org.", "www.example.org.", "A")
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
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	created, err := service.CreateZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), ZoneCreateInput{Name: "example.org", Kind: "hosted", Settings: map[string][]string{"regions": {"eu"}}})
	if err != nil || created.Name != "example.org." || mutator.lastCreate.Name != "example.org." || !slices.Equal(mutator.lastCreate.Settings["regions"], []string{"eu"}) {
		t.Fatalf("CreateZone() = %+v, %v", created, err)
	}
	kind := "managed"
	updated, err := service.UpdateZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.", ZoneUpdateInput{Kind: kind})
	if err != nil || updated.Kind != "managed" || mutator.updates != 1 {
		t.Fatalf("UpdateZone() = %+v, %v; calls=%d", updated, err, mutator.updates)
	}
	if mutator.lastUpdate.Kind != "managed" {
		t.Fatalf("update input = %+v, want only kind", mutator.lastUpdate)
	}
	if err := service.DeleteZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org."); err != nil || mutator.deletes != 1 {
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
			service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}})
			if err != nil {
				t.Fatalf("NewService() error = %v", err)
			}
			kind := "native"
			_, err = service.UpdateZone(t.Context(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.", ZoneUpdateInput{Kind: kind})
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
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.CreateZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), ZoneCreateInput{Name: "example.org.", Kind: "native"})
	if !errors.Is(err, ErrZoneConflict) {
		t.Fatalf("error = %v, want zone conflict", err)
	}
}

func TestDeleteZoneDoesNotCallMutationWhenServerIsUnauthorized(t *testing.T) {
	mutator := &fakeZoneMutator{}
	service, err := newTestService(fakeServerReader{mutator: mutator, err: authz.ErrNotFound}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	err = service.DeleteZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.")
	if !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("error = %v, want server not found", err)
	}
	if mutator.deletes != 0 {
		t.Fatalf("delete calls = %d, want zero", mutator.deletes)
	}
}
func TestDeleteZoneReportsUncertainOutcomeOnTimeout(t *testing.T) {
	mutator := &fakeZoneMutator{deleteErr: &connector.Error{Kind: connector.ErrTimeout}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	err = service.DeleteZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.")
	if !errors.Is(err, ErrZoneMutationUncertain) || !errors.Is(err, ErrZoneTimeout) {
		t.Fatalf("error = %v, want uncertain timeout", err)
	}
}

func TestRejectedZoneDeleteLeavesOnlyUnrelatedGrants(t *testing.T) {
	environmentID, serverID := uuid.New(), uuid.New()
	selected := authz.Relationship{Principal: authz.User("reader"), Relation: authz.RelationViewer, EnvironmentID: environmentID.String(), ServerID: serverID.String(), ZoneID: "same.example."}
	operator := selected
	operator.Principal, operator.Relation = authz.User("operator"), authz.RelationOperator
	other := selected
	other.ServerID = uuid.NewString()
	cleaner := &fakeZoneGrantCleaner{grants: []authz.Relationship{selected, operator, other}}
	mutator := &fakeZoneMutator{deleteErr: &connector.Error{Kind: connector.ErrAuthentication, StatusCode: 403}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}, ZoneGrantCleaner: cleaner})
	if err != nil {
		t.Fatal(err)
	}
	err = service.DeleteZone(context.Background(), authz.User(uuid.NewString()), environmentID, serverID, selected.ZoneID)
	if !errors.Is(err, ErrZoneAuthentication) || len(cleaner.grants) != 1 || cleaner.grants[0] != other || mutator.deletes != 1 {
		t.Fatalf("failed deletion restored grants: err=%v grants=%+v deletes=%d", err, cleaner.grants, mutator.deletes)
	}
}

func TestDeleteZoneRevokesSelectedZoneGrants(t *testing.T) {
	mutator := &fakeZoneMutator{}
	cleaner := &fakeZoneGrantCleaner{}
	locker := &fakeDNSLocker{}
	environmentID, serverID := uuid.New(), uuid.New()
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}, ZoneGrantCleaner: cleaner, Locker: locker})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	if err := service.DeleteZone(context.Background(), authz.User(uuid.NewString()), environmentID, serverID, "example.org."); err != nil {
		t.Fatalf("DeleteZone() error = %v", err)
	}
	if locker.calls != 1 || cleaner.calls != 1 || cleaner.environmentID != environmentID.String() || cleaner.serverID != serverID.String() || cleaner.zoneID != "example.org." {
		t.Fatalf("cleanup = %+v, want one environment zone cleanup", cleaner)
	}
}

func TestDeleteZoneRetryCleansGrantsAfterCleanupFailure(t *testing.T) {
	mutator := &fakeZoneMutator{deleteErrs: []error{nil, &connector.Error{Kind: connector.ErrNotFound}}}
	cleaner := &fakeZoneGrantCleaner{err: errors.New("temporary authorization failure")}
	environmentID, serverID := uuid.New(), uuid.New()
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}, ZoneGrantCleaner: cleaner})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	if err := service.DeleteZone(context.Background(), authz.User(uuid.NewString()), environmentID, serverID, "example.org."); !errors.Is(err, ErrZoneDependency) {
		t.Fatalf("first DeleteZone() error = %v, want dependency error", err)
	}
	if mutator.deletes != 0 {
		t.Fatalf("first DeleteZone() deletes = %d, want zero when authorization cleanup fails", mutator.deletes)
	}
	cleaner.err = nil
	if err := service.DeleteZone(context.Background(), authz.User(uuid.NewString()), environmentID, serverID, "example.org."); err != nil {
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
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}, ZoneGrantCleaner: cleaner})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	if err := service.DeleteZone(context.Background(), authz.User(uuid.NewString()), environmentID, serverID, "example.org."); err != nil {
		t.Fatalf("DeleteZone() error = %v, want nil for already absent zone", err)
	}
	if cleaner.calls != 1 {
		t.Fatalf("cleanup calls = %d, want one", cleaner.calls)
	}
}

func TestReplaceRRsetValidatesBeforeServerMutation(t *testing.T) {
	calls := 0
	service, err := newTestService(fakeServerReader{mutationCalls: &calls}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.ReplaceRRset(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.", RRsetReplaceInput{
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
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	value, err := service.ReplaceRRset(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.", RRsetReplaceInput{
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
	mutator := &fakeRRsetMutator{fakeZoneMutator: &fakeZoneMutator{fakeZoneReader: fakeZoneReader{err: &connector.Error{Kind: connector.ErrTimeout}}}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	_, err = service.ReplaceRRset(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.", RRsetReplaceInput{
		Name: "www.example.org.", Type: "A", TTL: 300, Records: []Record{{Content: "192.0.2.1"}},
	})
	if !errors.Is(err, ErrZoneMutationUncertain) || !errors.Is(err, ErrZoneTimeout) {
		t.Fatalf("ReplaceRRset() error = %v, want uncertain timeout", err)
	}
}

func TestDeleteRRsetValidatesBeforeServerMutation(t *testing.T) {
	calls := 0
	service, err := newTestService(fakeServerReader{mutationCalls: &calls}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	err = service.DeleteRRset(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.", "", "A")
	if !errors.Is(err, ErrZoneInput) {
		t.Fatalf("DeleteRRset() error = %v, want ErrZoneInput", err)
	}
	if calls != 0 {
		t.Fatalf("mutation client calls = %d, want zero", calls)
	}
}

func TestDeleteRRsetUsesCanonicalIdentity(t *testing.T) {
	mutator := &fakeRRsetMutator{fakeZoneMutator: &fakeZoneMutator{}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	if err := service.DeleteRRset(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.", "www.example.org", "a"); err != nil {
		t.Fatalf("DeleteRRset() error = %v", err)
	}
	if mutator.deleteName != "www.example.org." || mutator.deleteType != "A" {
		t.Fatalf("delete identity = %q/%q", mutator.deleteName, mutator.deleteType)
	}
}

func TestDeleteRRsetReportsUncertainOutcomeOnTimeout(t *testing.T) {
	mutator := &fakeRRsetMutator{fakeZoneMutator: &fakeZoneMutator{}, deleteErr: &connector.Error{Kind: connector.ErrTimeout}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	err = service.DeleteRRset(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.", "www.example.org.", "A")
	if !errors.Is(err, ErrZoneMutationUncertain) || !errors.Is(err, ErrZoneTimeout) {
		t.Fatalf("DeleteRRset() error = %v, want uncertain timeout", err)
	}
}

func (f fakeServerReader) GetDNSSEC(ctx context.Context, _ authz.Principal, _, _ uuid.UUID, zoneID string) (connector.DNSSEC, error) {
	if f.err != nil {
		return connector.DNSSEC{}, f.err
	}
	return f.reader.GetDNSSEC(ctx, zoneID)
}
func (f fakeServerReader) ClientForZoneMutation(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, _ string) (connector.ZoneMutator, error) {
	return f.ClientForMutation(ctx, actor, environmentID, serverID)
}
func (f fakeServerReader) ClientForZoneAdministration(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, _ string) (connector.ZoneMutator, error) {
	return f.ClientForMutation(ctx, actor, environmentID, serverID)
}
func (f fakeServerReader) ListZones(context.Context, authz.Principal, uuid.UUID, uuid.UUID, connector.PageInput) (server.ZonePage, error) {
	return server.ZonePage{Items: f.listedZones}, f.listErr
}

func (f fakeServerReader) GetZone(ctx context.Context, _ authz.Principal, _, _ uuid.UUID, zoneID string) (server.Zone, error) {
	if f.roleCalls != nil {
		*f.roleCalls++
	}
	if err := errors.Join(f.err, f.roleErr); err != nil {
		return server.Zone{}, err
	}
	zone, err := f.reader.GetZone(ctx, zoneID)
	return server.Zone{Zone: zone, Role: f.roles[zoneID]}, err
}

type allowDNSAuthorizer struct{}

func (allowDNSAuthorizer) Authorize(context.Context, authz.Principal, authz.Permission, authz.Resource) error {
	return nil
}

func newTestService(servers serverClientProvider, opts Options) (*Service, error) {
	if opts.Audit == nil {
		writer, err := audit.NewWriter(&auditMemoryStore{})
		if err != nil {
			return nil, err
		}
		opts.Audit = writer
	}
	if opts.Locker == nil {
		opts.Locker = &fakeDNSLocker{}
	}
	if opts.ZoneGrantCleaner == nil {
		opts.ZoneGrantCleaner = &fakeZoneGrantCleaner{}
	}
	return NewService(servers, opts)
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

func (f fakeZoneReader) GetZoneMetadata(context.Context, string) (connector.ZoneMetadata, error) {
	metadata := connector.ZoneMetadata{ID: f.zone.ID, Name: f.zone.Name, Kind: f.zone.Kind, Serial: f.zone.Serial, DeleteZone: true}
	if f.zone.Capabilities != nil {
		metadata.Actions = f.zone.Capabilities.Actions
	}
	return metadata, f.err
}

func (f fakeServerReader) GetZoneMetadata(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (server.Zone, error) {
	return f.GetZone(ctx, actor, environmentID, serverID, zoneID)
}

func (fakeServerReader) GetZoneSettings(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.ZoneSettings, error) {
	return connector.ZoneSettings{}, connector.ErrUnsupported
}

func testZoneItems(s *Service, ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID) ([]server.Zone, error) {
	page, err := s.ListZones(ctx, actor, environmentID, serverID, connector.PageInput{})
	return page.Items, err
}
