package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/dns"
)

func TestDNSRejectionsIncludePowerDNSDiagnostic(t *testing.T) {
	for _, test := range []struct {
		name     string
		response func(error) error
	}{
		{"list zones", listZonesError},
		{"get zone", getZoneError},
		{"get DNSSEC", getDNSSECError},
		{"create zone", createZoneError},
		{"update zone", updateZoneError},
		{"delete zone", deleteZoneError},
		{"update DNSSEC", updateDNSSECError},
		{"replace RRset", replaceRRsetError},
		{"delete RRset", deleteRRsetError},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := errors.Join(dns.ErrZoneValidation, &connector.Error{Kind: connector.ErrValidation, Detail: "PowerDNS validation explanation"})
			body := handlerProblem(t, test.response(err))
			if body.Status != 422 || !strings.Contains(body.Detail, "PowerDNS validation explanation") {
				t.Fatalf("rejection response = %+v, want 422 with upstream explanation", body)
			}
			if strings.Contains(test.name, "DNSSEC") && body.Code != "dnssec_rejected" {
				t.Fatalf("validation rejection code = %q, want dnssec_rejected", body.Code)
			}
		})
	}
	status, _, detail := actionProblem(errors.Join(dns.ErrZoneValidation, &connector.Error{Kind: connector.ErrValidation, Detail: "PowerDNS action explanation"}))
	if status != 422 || !strings.Contains(detail, "PowerDNS action explanation") {
		t.Fatalf("action rejection = %d %q, want upstream explanation", status, detail)
	}
}
