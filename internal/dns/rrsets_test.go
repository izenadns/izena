package dns

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestValidateRRsetReplaceInputAcceptsRepresentativeRecords(t *testing.T) {
	tests := []struct {
		name    string
		rrType  string
		content string
	}{
		{name: "a", rrType: "A", content: "192.0.2.10"},
		{name: "aaaa", rrType: "AAAA", content: "2001:db8::10"},
		{name: "cname", rrType: "CNAME", content: "server.example.org."},
		{name: "mx", rrType: "MX", content: "10 mail.example.org."},
		{name: "txt", rrType: "TXT", content: `"hello world"`},
		{name: "srv", rrType: "SRV", content: "10 20 443 service.example.org."},
		{name: "caa", rrType: "CAA", content: `0 issue "letsencrypt.org"`},
		{name: "ns", rrType: "NS", content: "ns1.example.org."},
		{name: "relative ns", rrType: "NS", content: "ns1.example.org"},
		{name: "root ns", rrType: "NS", content: "."},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			validated, err := validateRRsetReplaceInput(RRsetReplaceInput{Name: "www.example.org", Type: test.rrType, TTL: 300, Records: []Record{{Content: test.content}}})
			if err != nil {
				t.Fatalf("validateRRsetReplaceInput() error = %v", err)
			}
			if validated.Name != "www.example.org." || validated.Type != test.rrType {
				t.Fatalf("validated identity = %q/%q", validated.Name, validated.Type)
			}
			if validated.Records[0].Content != test.content {
				t.Fatalf("record content = %q, want unchanged %q", validated.Records[0].Content, test.content)
			}
		})
	}
}

func TestValidateRRsetReplaceInputRejectsMalformedValues(t *testing.T) {
	tests := []struct {
		name  string
		input RRsetReplaceInput
	}{
		{name: "empty owner", input: RRsetReplaceInput{Type: "A", TTL: 300, Records: []Record{{Content: "192.0.2.1"}}}},
		{name: "empty records", input: RRsetReplaceInput{Name: "example.org.", Type: "A", TTL: 300}},
		{name: "double trailing dot", input: RRsetReplaceInput{Name: "example.org..", Type: "NS", TTL: 300, Records: []Record{{Content: "ns1.example.org.."}}}},
		{name: "malformed ns target", input: RRsetReplaceInput{Name: "example.org.", Type: "NS", TTL: 300, Records: []Record{{Content: "ns1.example.org.."}}}},
		{name: "invalid type", input: RRsetReplaceInput{Name: "example.org.", Type: "A?", TTL: 300, Records: []Record{{Content: "192.0.2.1"}}}},
		{name: "negative ttl", input: RRsetReplaceInput{Name: "example.org.", Type: "A", TTL: -1, Records: []Record{{Content: "192.0.2.1"}}}},
		{name: "invalid address", input: RRsetReplaceInput{Name: "example.org.", Type: "A", TTL: 300, Records: []Record{{Content: "not-an-address"}}}},
		{name: "invalid mx", input: RRsetReplaceInput{Name: "example.org.", Type: "MX", TTL: 300, Records: []Record{{Content: "mail.example.org."}}}},
		{name: "multiple cname records", input: RRsetReplaceInput{Name: "example.org.", Type: "CNAME", TTL: 300, Records: []Record{{Content: "one.example.org."}, {Content: "two.example.org."}}}},
		{name: "negative comment time", input: RRsetReplaceInput{Name: "example.org.", Type: "TXT", TTL: 300, Records: []Record{{Content: `"ok"`}}, Comments: []Comment{{ModifiedAt: time.Unix(-1, 0)}}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := validateRRsetReplaceInput(test.input); !errors.Is(err, ErrZoneInput) {
				t.Fatalf("error = %v, want ErrZoneInput", err)
			}
		})
	}
}

func TestCanonicalRRsetIdentity(t *testing.T) {
	for _, test := range []struct {
		name string
		want string
	}{
		{name: "www.example.org", want: "www.example.org."},
		{name: " www.example.org. ", want: "www.example.org."},
		{name: ".", want: "."},
		{name: "*.example.org", want: "*.example.org."},
		{name: ""},
		{name: "   "},
		{name: "www.example.org.."},
		{name: "www.*.example.org"},
		{name: "www.\xff.example.org"},
		{name: strings.Repeat("a", 64) + ".example.org"},
	} {
		t.Run(test.name, func(t *testing.T) {
			name, rrType, err := canonicalRRsetIdentity(test.name, "a")
			if test.want == "" {
				if !errors.Is(err, ErrZoneInput) {
					t.Fatalf("canonicalRRsetIdentity() error = %v, want ErrZoneInput", err)
				}
				return
			}
			if err != nil || name != test.want || rrType != "A" {
				t.Fatalf("identity = %q/%q, %v; want %q/A", name, rrType, err, test.want)
			}
		})
	}
}

func TestValidateRRsetRejectsNamesOver255Bytes(t *testing.T) {
	label := strings.Repeat("é", 31) // 62 bytes, within the 63-byte label limit.
	name := strings.Join([]string{label, label, label, label, label}, ".")
	if len(name) <= maxRRsetNameLength || len([]rune(name)) > maxRRsetNameLength {
		t.Fatalf("test name lengths = %d bytes/%d runes, want byte overflow within rune limit", len(name), len([]rune(name)))
	}
	if _, _, err := canonicalRRsetIdentity(name, "A"); !errors.Is(err, ErrZoneInput) {
		t.Fatalf("canonicalRRsetIdentity() error = %v, want ErrZoneInput", err)
	}
}

func FuzzValidateRRsetReplaceInputDoesNotPanic(f *testing.F) {
	f.Add("www.example.org.", "A", "192.0.2.1", int64(300))
	f.Add("*.example.org.", "TXT", `"hello"`, int64(0))
	f.Fuzz(func(t *testing.T, name, rrType, content string, ttl int64) {
		_, _ = validateRRsetReplaceInput(RRsetReplaceInput{
			Name: name, Type: rrType, TTL: ttl, Records: []Record{{Content: content}},
		})
	})
}
