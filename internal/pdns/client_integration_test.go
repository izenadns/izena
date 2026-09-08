//go:build integration

package pdns

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestPowerDNSFixtureDNSSECAndRectify(t *testing.T) {
	baseURL := os.Getenv("IZENA_PDNS_URL")
	apiKey := os.Getenv("IZENA_PDNS_API_KEY")
	if baseURL == "" || apiKey == "" {
		t.Fatal("IZENA_PDNS_URL and IZENA_PDNS_API_KEY are required for the PowerDNS fixture")
	}
	client, err := NewClient(Config{BaseURL: baseURL, ServerID: "localhost", APIKey: apiKey, ActionTimeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	if _, err := client.Probe(t.Context()); err != nil {
		t.Fatalf("Probe() error = %v", err)
	}
	zoneID := fmt.Sprintf("pr018-%d.example.", time.Now().UnixNano())
	if _, err := client.CreateZone(context.Background(), ZoneCreateInput{Name: zoneID, Kind: "native", Nameservers: []string{"ns1." + zoneID}}); err != nil {
		t.Fatalf("CreateZone() error = %v", err)
	}
	t.Cleanup(func() { _ = client.DeleteZone(context.Background(), zoneID) })
	for _, test := range []struct {
		requestedType string
		returnedType  string
		content       string
	}{
		{requestedType: "TYPE1", returnedType: "A", content: "192.0.2.1"},
		{requestedType: "TYPE65280", returnedType: "TYPE65280", content: `\# 4 01020304`},
	} {
		t.Run(test.requestedType, func(t *testing.T) {
			name := "numeric." + zoneID
			if err := client.ReplaceRRset(t.Context(), zoneID, RRsetReplaceInput{
				Name: name, Type: test.requestedType, TTL: 300, Records: []Record{{Content: test.content}},
			}); err != nil {
				t.Fatalf("ReplaceRRset() error = %v", err)
			}
			rrset, err := client.GetRRset(t.Context(), zoneID, name, test.requestedType)
			if err != nil {
				t.Fatalf("GetRRset() error = %v", err)
			}
			if rrset.Name != name || rrset.Type != test.returnedType || rrset.TTL != 300 || len(rrset.Records) != 1 || rrset.Records[0].Content != test.content {
				t.Fatalf("rrset = %+v", rrset)
			}
		})
	}
	status, err := client.GetDNSSEC(context.Background(), zoneID)
	if err != nil || status.Enabled {
		t.Fatalf("initial DNSSEC status = %+v, error = %v", status, err)
	}
	if err := client.SetDNSSEC(context.Background(), zoneID, true); err != nil {
		t.Fatalf("SetDNSSEC(true) error = %v", err)
	}
	status, err = client.GetDNSSEC(context.Background(), zoneID)
	if err != nil || !status.Enabled || status.Active == nil || !*status.Active {
		t.Fatalf("secured DNSSEC status = %+v, error = %v", status, err)
	}
	if len(status.Keys) == 0 {
		t.Fatalf("secured DNSSEC keys = %+v, want PowerDNS public key metadata", status.Keys)
	}
	if err := client.RectifyZone(context.Background(), zoneID); err != nil {
		t.Fatalf("RectifyZone() error = %v", err)
	}
	if err := client.SetDNSSEC(context.Background(), zoneID, false); err != nil {
		t.Fatalf("SetDNSSEC(false) error = %v", err)
	}
	status, err = client.GetDNSSEC(context.Background(), zoneID)
	if err != nil || status.Enabled {
		t.Fatalf("unsecured DNSSEC status = %+v, error = %v", status, err)
	}
}

func TestPowerDNSFixtureNotifyAndAXFR(t *testing.T) {
	primaryURL := os.Getenv("IZENA_PDNS_PRIMARY_URL")
	secondaryURL := os.Getenv("IZENA_PDNS_SECONDARY_URL")
	apiKey := os.Getenv("IZENA_PDNS_API_KEY")
	if primaryURL == "" || secondaryURL == "" || apiKey == "" {
		t.Fatal("IZENA_PDNS_PRIMARY_URL, IZENA_PDNS_SECONDARY_URL and IZENA_PDNS_API_KEY are required for action fixtures")
	}
	primary, err := NewClient(Config{BaseURL: primaryURL, ServerID: "localhost", APIKey: apiKey, ActionTimeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("primary NewClient() error = %v", err)
	}
	secondary, err := NewClient(Config{BaseURL: secondaryURL, ServerID: "localhost", APIKey: apiKey, ActionTimeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("secondary NewClient() error = %v", err)
	}
	zoneID := fmt.Sprintf("pr018-actions-%d.example.", time.Now().UnixNano())
	if _, err := primary.CreateZone(context.Background(), ZoneCreateInput{Name: zoneID, Kind: "primary", Nameservers: []string{"ns1." + zoneID}}); err != nil {
		t.Fatalf("primary CreateZone() error = %v", err)
	}
	t.Cleanup(func() { _ = primary.DeleteZone(context.Background(), zoneID) })
	if err := primary.NotifyZone(context.Background(), zoneID); err != nil {
		t.Fatalf("NotifyZone() error = %v", err)
	}
	primaryIP := os.Getenv("IZENA_PDNS_PRIMARY_IP")
	if primaryIP == "" {
		primaryIP = "10.253.0.10"
	}
	if _, err := secondary.CreateZone(context.Background(), ZoneCreateInput{Name: zoneID, Kind: "secondary", Nameservers: []string{"ns1." + zoneID}, Masters: []string{primaryIP + ":5353"}}); err != nil {
		t.Fatalf("secondary CreateZone() error = %v", err)
	}
	t.Cleanup(func() { _ = secondary.DeleteZone(context.Background(), zoneID) })
	if err := secondary.AxfrZone(context.Background(), zoneID); err != nil {
		t.Fatalf("AxfrZone() error = %v", err)
	}
}
