package audit

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
)

func TestWriterBoundsServerDiagnostics(t *testing.T) {
	name := strings.Repeat("界", 200)
	writer, err := NewWriter(&memoryStore{})
	if err != nil {
		t.Fatal(err)
	}
	event, err := writer.Record(t.Context(), Input{
		Actor: authz.User(uuid.New()), Action: ActionServerTest, ResourceType: "server", RequestID: uuid.NewString(),
		Details: map[string]string{
			"rrset_name":   name,
			"error_detail": "Record token.example. has invalid content", "test_code": "invalid_server",
		},
	}, StatusFailed, "invalid_server")
	if err != nil {
		t.Fatal(err)
	}
	if event.Details["rrset_name"] != name || event.Details["error_detail"] != "Record token.example. has invalid content" || event.Details["test_code"] != "invalid_server" {
		t.Fatal("lost valid Unicode name or provider diagnostic")
	}
}
