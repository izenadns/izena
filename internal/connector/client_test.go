package connector

import (
	"errors"
	"slices"
	"testing"

	"github.com/izenadns/izena-connector-interface/connector"
)

func TestCollectPagesPassesOpaqueCursorUnchanged(t *testing.T) {
	const next = "opaque+/="
	var cursors []string
	records, err := collectPages(t.Context(), 100, func(input connector.PageInput) (connector.Page[string], error) {
		cursors = append(cursors, input.Cursor)
		switch input.Cursor {
		case "":
			return connector.Page[string]{Items: []string{"first"}, NextCursor: next}, nil
		case next:
			return connector.Page[string]{Items: []string{"second"}}, nil
		default:
			t.Fatalf("unexpected cursor %q", input.Cursor)
			return connector.Page[string]{}, connector.ErrValidation
		}
	})
	if err != nil || !slices.Equal(records, []string{"first", "second"}) || !slices.Equal(cursors, []string{"", next}) {
		t.Fatalf("collectPages() = %v, %v; cursors = %v", records, err, cursors)
	}
}

func TestDecodeResultWithOptionalValue(t *testing.T) {
	_, err := decodeResult[connector.Zone]([]byte(`{"Error":{"Kind":"not_found"}}`), nil)
	if !errors.Is(err, connector.ErrNotFound) {
		t.Fatalf("error-only result = %v, want not found", err)
	}
	for _, output := range []string{`{}`, `{"Value":null}`} {
		if _, err := decodeResult[struct{}]([]byte(output), nil); err != nil {
			t.Fatalf("void result %s = %v", output, err)
		}
		if _, err := decodeResult[connector.Zone]([]byte(output), nil); !errors.Is(err, connector.ErrMalformed) {
			t.Fatalf("required result %s = %v, want malformed", output, err)
		}
	}
	update, err := decodeResult[connector.ZoneUpdateResult](
		[]byte(`{"Value":{"Attempted":true},"Error":{"Kind":"timeout"}}`), nil,
	)
	if !update.Attempted || !errors.Is(err, connector.ErrTimeout) {
		t.Fatalf("partial update = %+v, %v", update, err)
	}
}
