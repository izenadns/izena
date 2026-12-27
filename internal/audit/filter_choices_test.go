package audit

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

func TestFilterChoicesUseIndependentStableValueCursor(t *testing.T) {
	store := &auditQueryStub{choices: []db.AuditFilterChoiceRecord{
		{Value: "access.grant.create"}, {Value: "access.grant.delete"},
	}}
	service := testAuditService(t, store, allowEnvironmentChecker{allowed: true})
	environmentID, parent := uuid.New(), testParent()
	store.environment = map[uuid.UUID]db.EnvironmentRecord{environmentID: {ID: environmentID}}
	filter := ChoiceFilter{Dimension: ChoiceAction, Limit: 1,
		Filter: Filter{Parent: &parent, Action: "access.grant.delete", Query: "  example  ", Cursor: "event pagination is ignored", Limit: 20}}
	first, err := service.FilterChoices(t.Context(), authz.User(uuid.New()), environmentID, filter)
	if err != nil || len(first.Items) != 1 || first.Items[0].Value != "access.grant.create" || first.NextCursor == "" {
		t.Fatalf("first choice page=%+v err=%v", first, err)
	}
	query := store.lastChoiceFilter
	if query.Limit != 2 || query.Filter.Query != "example" || query.Filter.Action != "access.grant.delete" || query.Filter.EnvironmentID == nil || *query.Filter.EnvironmentID != environmentID || query.Filter.Parent == nil || *query.Filter.Parent != parent || query.Filter.BeforeID != nil || query.Filter.BeforeTime != nil {
		t.Fatalf("incorrect contextual choice query: %+v", query)
	}
	store.choices = store.choices[1:]
	filter.Cursor, filter.Limit = first.NextCursor, 0
	last, err := service.FilterChoices(t.Context(), authz.User(uuid.New()), environmentID, filter)
	if err != nil || len(last.Items) != 1 || last.Items[0].Value != "access.grant.delete" || last.NextCursor != "" {
		t.Fatalf("terminal choice page=%+v err=%v", last, err)
	}
	if query := store.lastChoiceFilter; query.AfterValue != "access.grant.create" || query.Limit != 101 {
		t.Fatalf("next choice query = %+v, want the default page after access.grant.create", query)
	}
}

func TestFilterChoiceValidationRejectsBeforeStoreRead(t *testing.T) {
	id := uuid.New()
	invalidJSON := func(value string) string { return base64.RawURLEncoding.EncodeToString([]byte(value)) }
	for name, filter := range map[string]ChoiceFilter{
		"unknown dimension":      {Dimension: "unknown"},
		"negative limit":         {Dimension: ChoiceActor, Limit: -1},
		"large limit":            {Dimension: ChoiceActor, Limit: 101},
		"zero parent filter":     {Dimension: ChoiceParent, Filter: Filter{Parent: new(db.ParentRef)}},
		"unknown status":         {Dimension: ChoiceStatus, Filter: Filter{Status: "complete"}},
		"malformed cursor":       {Dimension: ChoiceActor, Cursor: "!notbase64"},
		"event cursor":           {Dimension: ChoiceActor, Cursor: EncodeCursor(time.Now(), id)},
		"other dimension cursor": {Dimension: ChoiceActor, Cursor: encodeChoiceCursor(ChoiceAction, "user.enable")},
		"invalid actor cursor":   {Dimension: ChoiceActor, Cursor: invalidJSON(`{"dimension":"actor","value":"user:not-a-uuid"}`)},
		"extra cursor keys":      {Dimension: ChoiceStatus, Cursor: invalidJSON(`{"dimension":"status","value":"failed","extra":true}`)},
		"trailing cursor JSON":   {Dimension: ChoiceStatus, Cursor: invalidJSON(`{"dimension":"status","value":"failed"}{}`)},
	} {
		t.Run(name, func(t *testing.T) {
			store := &auditQueryStub{}
			environmentID := uuid.New()
			store.environment = map[uuid.UUID]db.EnvironmentRecord{environmentID: {ID: environmentID}}
			service := testAuditService(t, store, allowEnvironmentChecker{allowed: true})
			_, err := service.FilterChoices(t.Context(), authz.User(uuid.New()), environmentID, filter)
			if (!errors.Is(err, ErrInvalidEvent) && !errors.Is(err, ErrInvalidCursor)) || store.lastChoiceFilter != nil {
				t.Fatalf("invalid choice filter err=%v query=%+v", err, store.lastChoiceFilter)
			}
		})
	}
}

func TestChoiceLabelsPreserveNamesWithinDisplayBounds(t *testing.T) {
	for _, sample := range []struct {
		dimension ChoiceDimension
		row       db.AuditFilterChoiceRecord
		want      string
	}{
		{ChoiceActor, db.AuditFilterChoiceRecord{Value: "system"}, "System"},
		{ChoiceActor, db.AuditFilterChoiceRecord{Value: "user:id", Name: "Token operations", Email: "secrets@example.test"}, "Token operations (secrets@example.test)"},
		{ChoiceActor, db.AuditFilterChoiceRecord{Value: "user:id", Name: "line\nbreak", Email: "old@example.test"}, "old@example.test"},
		{ChoiceParent, db.AuditFilterChoiceRecord{Value: "server-id", Name: "Detached primary"}, "Detached primary"},
		{ChoiceActor, db.AuditFilterChoiceRecord{Value: "user:id", Name: " \t "}, "user:id"},
		{ChoiceActor, db.AuditFilterChoiceRecord{Value: "user:id", Name: strings.Repeat("n", 512), Email: strings.Repeat("e", 512)}, strings.Repeat("n", 512)},
		{ChoiceActor, db.AuditFilterChoiceRecord{Value: "user:id", Name: strings.Repeat("界", 200), Email: "old@example.test"}, strings.Repeat("界", 200) + " (old@example.test)"},
		{ChoiceActor, db.AuditFilterChoiceRecord{Value: "user:id", Name: strings.Repeat("🟢", 200), Email: strings.Repeat("e", 250) + "@example.test"}, strings.Repeat("🟢", 200) + " (" + strings.Repeat("e", 250) + "@example.test)"},
		{ChoiceStatus, db.AuditFilterChoiceRecord{Value: "failed"}, "Failed"},
	} {
		if got := filterChoiceLabel(sample.dimension, sample.row); got != sample.want || utf8.RuneCountInString(got) > 1024 {
			t.Fatalf("choice label=%q want=%q", got, sample.want)
		}
	}
}
