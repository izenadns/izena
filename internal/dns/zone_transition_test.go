package dns

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
)

func TestZoneUpdateDistinguishesProviderPreflightAndUnchangedReadback(t *testing.T) {
	for _, test := range []struct {
		name      string
		preflight error
		readback  connector.Zone
		readError error
		want      error
	}{
		{name: "unsupported", preflight: connector.ErrUnsupported, want: ErrZoneUnsupported},
		{name: "preflight timeout", preflight: connector.ErrTimeout, want: ErrZoneTimeout},
		{name: "unchanged", readback: connector.Zone{Kind: "managed"}},
		{name: "changed upstream", readback: connector.Zone{Kind: "hosted"}, want: ErrZoneConflict},
		{name: "readback timeout", readError: connector.ErrTimeout, want: ErrZoneTimeout},
	} {
		t.Run(test.name, func(t *testing.T) {
			mutator := &fakeZoneMutator{
				updateResult:   &connector.ZoneUpdateResult{},
				updateErr:      test.preflight,
				fakeZoneReader: fakeZoneReader{zone: test.readback, err: test.readError},
			}
			service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}})
			if err != nil {
				t.Fatal(err)
			}
			_, err = service.UpdateZone(t.Context(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "opaque/zone?one#two", ZoneUpdateInput{Kind: "managed"})
			if !errors.Is(err, test.want) || errors.Is(err, ErrZoneMutationUncertain) || mutator.updates != 0 {
				t.Fatalf("error = %v, writes = %d; want %v without a write", err, mutator.updates, test.want)
			}
		})
	}
}
