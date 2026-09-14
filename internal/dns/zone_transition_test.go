package dns

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/pdns"
)

func TestKindOnlyPatchCannotConvertToSecondary(t *testing.T) {
	for _, kind := range []string{"native", "primary"} {
		t.Run(kind, func(t *testing.T) {
			mutator := &fakeZoneMutator{fakeZoneReader: fakeZoneReader{zone: pdns.Zone{ID: "example.test.", Name: "example.test.", Kind: kind}}}
			service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}})
			if err != nil {
				t.Fatal(err)
			}
			secondary := "secondary"
			_, err = service.UpdateZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.test.", ZoneUpdateInput{Kind: secondary})
			if !errors.Is(err, ErrZoneUnsupported) {
				t.Fatalf("kind-only %s to secondary error = %v, want unsupported", kind, err)
			}
			if mutator.updates != 0 {
				t.Fatalf("unsafe transition made %d upstream writes", mutator.updates)
			}
		})
	}
}

func TestKeepingSecondaryKindDoesNotRewriteTransferConfiguration(t *testing.T) {
	mutator := &fakeZoneMutator{fakeZoneReader: fakeZoneReader{zone: pdns.Zone{ID: "example.test.", Name: "example.test.", Kind: "secondary"}}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatal(err)
	}
	secondary := "secondary"
	zone, err := service.UpdateZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.test.", ZoneUpdateInput{Kind: secondary})
	if err != nil || zone.Kind != "secondary" {
		t.Fatalf("existing secondary = %+v, %v", zone, err)
	}
	if mutator.updates != 0 {
		t.Fatalf("unchanged secondary kind made %d upstream writes", mutator.updates)
	}
}

func TestSecondaryMetadataFailureDoesNotClaimAnUncertainMutation(t *testing.T) {
	mutator := &fakeZoneMutator{fakeZoneReader: fakeZoneReader{err: &pdns.Error{Kind: pdns.ErrTimeout}}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatal(err)
	}
	kind := "secondary"
	_, err = service.UpdateZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.test.", ZoneUpdateInput{Kind: kind})
	if !errors.Is(err, ErrZoneTimeout) || errors.Is(err, ErrZoneMutationUncertain) {
		t.Fatalf("read-only secondary failure = %v", err)
	}
	if mutator.updates != 0 {
		t.Fatal("secondary read failure attempted a mutation")
	}
}

type secondaryMetadataMutator struct{ *fakeZoneMutator }

func (*secondaryMetadataMutator) GetZoneMetadata(context.Context, string) (pdns.ZoneMetadata, error) {
	return pdns.ZoneMetadata{ID: "example.test.", Name: "example.test.", Kind: "secondary"}, nil
}

func TestSecondaryNoOpRejectsChangedKindAndReadbackFailureWithoutWriting(t *testing.T) {
	for _, test := range []struct {
		name    string
		current pdns.Zone
		failure error
		want    error
	}{
		{name: "kind changed outside izena", current: pdns.Zone{ID: "example.test.", Kind: "primary"}, want: ErrSecondaryConversion},
		{name: "readback timed out", failure: &pdns.Error{Kind: pdns.ErrTimeout}, want: ErrZoneTimeout},
	} {
		t.Run(test.name, func(t *testing.T) {
			mutator := &secondaryMetadataMutator{fakeZoneMutator: &fakeZoneMutator{fakeZoneReader: fakeZoneReader{zone: test.current, err: test.failure}}}
			service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}})
			if err != nil {
				t.Fatal(err)
			}
			kind := "secondary"
			_, err = service.UpdateZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.test.", ZoneUpdateInput{Kind: kind})
			if !errors.Is(err, test.want) || errors.Is(err, ErrZoneMutationUncertain) {
				t.Fatalf("secondary no-op error = %v, want %v", err, test.want)
			}
			if mutator.updates != 0 {
				t.Fatal("secondary no-op failure attempted mutation")
			}
		})
	}
}
