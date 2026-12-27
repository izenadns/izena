package census

import (
	"strings"
	"testing"

	"github.com/izenadns/izena/internal/db"
)

func TestServerViewBoundsProbeDiagnostics(t *testing.T) {
	got := serverView(db.ServerRecord{LastTestCode: new("  \x00" + strings.Repeat("λ", 125))}, nil)
	if got.TestCode != strings.Repeat("λ", 100) {
		t.Fatal("expected 100 printable runes")
	}
}
