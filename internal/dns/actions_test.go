package dns

import (
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

func TestZoneActionsRequirePermissionAndAdvertisedCapability(t *testing.T) {
	actor, env, id := authz.User(uuid.New()), uuid.New(), uuid.New()
	for _, tc := range []struct {
		action connector.ZoneAction
		status string
		effect db.DispatchEffect
	}{
		{connector.ActionRectify, "completed", db.MaintenanceDispatch},
		{connector.ActionNotify, "completed", db.MaintenanceDispatch},
		{connector.ActionAXFR, "accepted", db.CountDispatch},
	} {
		t.Run(string(tc.action), func(t *testing.T) {
			mutator := &fakeActionMutator{fakeZoneMutator: testZoneMutator()}
			dispatch := &dispatchRecorder{}
			invoke := func(denied error) (ActionResult, error) {
				s := newTestService(t, fakeServerReader{mutator: mutator, err: denied}, Options{Dispatches: dispatch})
				return s.RunZoneAction(t.Context(), actor, env, id, "example.org.", testZoneContext, nil, tc.action)
			}
			if _, err := invoke(nil); !errors.Is(err, ErrZoneUnsupported) {
				t.Fatalf("without capability: %v", err)
			}
			mutator.metadataActions = []connector.ZoneAction{tc.action}
			if _, err := invoke(authz.ErrForbidden); !errors.Is(err, authz.ErrForbidden) || len(mutator.calls) != 0 || len(dispatch.effects) != 0 {
				t.Fatalf("rejected action: %v, calls=%v, effects=%v", err, mutator.calls, dispatch.effects)
			}
			result, err := invoke(nil)
			if err != nil || result.Status != tc.status || !slices.Equal(mutator.calls, []connector.ZoneAction{tc.action}) || !slices.Equal(dispatch.effects, []db.DispatchEffect{tc.effect}) {
				t.Fatalf("result=%+v, %v, calls=%v, effects=%v", result, err, mutator.calls, dispatch.effects)
			}
		})
	}
}
