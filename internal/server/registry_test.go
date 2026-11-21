package server

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
)

type registryTestProvider struct {
	client connector.Client
}

func (p registryTestProvider) Describe() connector.Description {
	return connector.Description{
		ID: "test-provider", Name: "Test Provider",
		ConnectionFields: []connector.ConnectionField{
			{Key: "account", Required: true},
			{Key: "token", Required: true, Secret: true, WriteOnly: true},
		},
	}
}

func (registryTestProvider) PrepareSettings(_ context.Context, settings map[string]string) (connector.PreparedSettings, error) {
	return connector.PreparedSettings{Settings: settings, TargetKey: settings["account"]}, nil
}

func (p registryTestProvider) Connect(config connector.ConnectionConfig) (connector.Client, error) {
	if config.Settings["account"] != "sample-account" || config.Secrets["token"] != "fixture-token" {
		return nil, connector.ErrInvalidServer
	}
	return p.client, nil
}

func TestConnectionDispatchesToItsStoredProvider(t *testing.T) {
	alternate := &serverTestClient{profile: connector.Profile{Version: "test-v1"}}
	powerDNS := &serverTestClient{}
	registry, err := NewRegistry(testProviderForClient(powerDNS), registryTestProvider{client: alternate})
	if err != nil {
		t.Fatal(err)
	}
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	service.registry = registry
	ctx := t.Context()
	actor, environment := authz.User(uuid.NewString()), uuid.New()
	created, err := service.Create(ctx, actor, environment, CreateInput{
		Name: "Alternate",
		Connection: ProviderConfiguration{
			Provider: "test-provider",
			Settings: map[string]string{"account": "sample-account"},
			Secrets:  map[string]string{"token": "fixture-token"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	stored := store.records[created.ID]
	if stored.ProviderID != "test-provider" || stored.TargetKey != "sample-account" {
		t.Fatal("connection stored the wrong provider or target")
	}
	if created.Settings["account"] != "sample-account" || len(created.Settings) != 1 || !created.CredentialConfigured {
		t.Fatal("connection response did not project the provider's public settings")
	}
	result, err := service.Test(ctx, actor, environment, created.ID)
	if err != nil || result.Status != "passed" || result.Version == nil || *result.Version != "test-v1" ||
		alternate.calls != 2 || powerDNS.calls != 0 {
		t.Fatalf("connection did not use the stored provider for both probes: %v", err)
	}
}
