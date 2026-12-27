package jobs

import (
	"strings"
	"testing"
)

func TestQueueName(t *testing.T) {
	const prefix = "izena_work_v1_"
	readable := strings.Repeat("a", 64-len(prefix))
	if QueueName("work", readable) != prefix+readable {
		t.Fatal("valid queue name changed")
	}
	encoded := QueueName("work", "a/b")
	for _, id := range []string{readable + "b", "a/b", strings.TrimPrefix(encoded, prefix)} {
		name := QueueName("work", id)
		if len(name) > 64 || !strings.HasPrefix(name, prefix+"hash-") || name == prefix+id {
			t.Fatalf("unsafe or ambiguous queue name %q for %q", name, id)
		}
	}
}
