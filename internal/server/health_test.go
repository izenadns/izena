package server

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
)

func TestBackgroundProbePreservesConfigurationTime(t *testing.T) {
	store := &serverTestStore{}
	probe := &serverTestClient{profile: connector.Profile{DaemonType: "Authoritative", Version: "5.0.0"}}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{}, testProviderForClient(probe))
	created, err := service.Create(context.Background(), authz.User(uuid.New()), uuid.New(), powerDNSCreate("primary", "https://dns.example.test", "localhost", "secret"))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	updatedAt := store.records[created.ID].UpdatedAt

	record := store.records[created.ID]
	if err := service.PersistHealth(t.Context(), record, service.ProbeHealth(t.Context(), record, time.Second)); err != nil {
		t.Fatal(err)
	}
	if probe.calls != 2 || store.diagnostics != 1 {
		t.Fatalf("health check calls=%d diagnostics=%d, want two probes and one diagnostic update", probe.calls, store.diagnostics)
	}
	if !store.records[created.ID].UpdatedAt.Equal(updatedAt) {
		t.Fatal("background health check changed the server configuration revision")
	}
}

func TestBackgroundProbeMarksUnavailableCredentialsAsFailed(t *testing.T) {
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	created, err := service.Create(context.Background(), authz.User(uuid.New()), uuid.New(), powerDNSCreate("primary", "https://dns.example.test", "localhost", "secret"))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	record := store.records[created.ID]
	credential := record.EncryptedSecrets["api_key"]
	credential.Version++
	record.EncryptedSecrets["api_key"] = credential
	if err := service.PersistHealth(t.Context(), record, service.ProbeHealth(t.Context(), record, time.Second)); err != nil {
		t.Fatal(err)
	}
	updated := store.records[created.ID]
	if updated.LastTestStatus == nil || *updated.LastTestStatus != "failed" {
		t.Fatalf("last test status = %v, want failed", updated.LastTestStatus)
	}
	if updated.LastTestCode == nil || *updated.LastTestCode != "invalid_server" {
		t.Fatalf("last test code = %v, want invalid_server", updated.LastTestCode)
	}
}
