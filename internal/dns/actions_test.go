package dns

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
)

func TestRectifyRequiresAdvertisedCapability(t *testing.T) {
	zone := connector.Zone{
		ID: "example.test.", Name: "example.test.", Kind: "hosted",
		Capabilities: &connector.ZoneCapabilities{},
	}
	mutator := &fakeActionMutator{
		fakeZoneMutator: &fakeZoneMutator{fakeZoneReader: fakeZoneReader{zone: zone}},
	}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.RectifyZone(t.Context(), authz.User(uuid.New()), uuid.New(), uuid.New(), zone.ID)
	if !errors.Is(err, ErrZoneUnsupported) || mutator.rectifyCalls != 0 {
		t.Fatalf("RectifyZone() = %v, calls = %d; want unsupported with no calls", err, mutator.rectifyCalls)
	}
}
