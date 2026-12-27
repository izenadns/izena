package group

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

func TestGroupTextRejectsNULAndMalformedUTF8(t *testing.T) {
	for _, input := range []struct{ name, description string }{
		{"Operators\x00Team", "Directory group"},
		{"Operators", "Directory\x00group"},
		{"Operators\xffTeam", "Directory group"},
		{"Operators", "Directory\xffgroup"},
	} {
		if _, _, err := normalize(input.name, input.description); !errors.Is(err, ErrInvalid) {
			t.Errorf("normalize(%q, %q) = %v, want invalid group input", input.name, input.description, err)
		}
	}
}

func TestGroupTextPreservesUnicodeAndEmptyDescriptions(t *testing.T) {
	for _, description := range []string{"", "  Línea uno\nLínea dos\t界  "} {
		name, normalizedDescription, err := normalize("  Operación\t界  ", description)
		if err != nil || name != "Operación\t界" {
			t.Fatalf("normalize Unicode name = %q, %v", name, err)
		}
		want := ""
		if description != "" {
			want = "Línea uno\nLínea dos\t界"
		}
		if normalizedDescription != want {
			t.Fatalf("normalized description = %q, want %q", normalizedDescription, want)
		}
	}
}

type groupSearchRepository struct{ Repository }

func (groupSearchRepository) ListGroups(context.Context, string, int, int) (db.GroupPage, error) {
	return db.GroupPage{}, nil
}

type groupSearchAuthorizer struct{}

func (groupSearchAuthorizer) RequireGlobalAdministrator(context.Context, authz.Principal) error {
	return nil
}

func TestGroupSearchRejectsInvalidText(t *testing.T) {
	service := &Service{repository: groupSearchRepository{}, authorizer: groupSearchAuthorizer{}}
	for _, search := range []string{"Operators\x00Team", "Operators\xffTeam"} {
		if _, err := service.List(t.Context(), authz.User(uuid.New()), search, 50, 0); !errors.Is(err, ErrInvalid) {
			t.Errorf("search %q = %v, want invalid group input", search, err)
		}
	}
}
