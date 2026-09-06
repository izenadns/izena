package dex

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/serviceaccount"
)

func TestMachineCredentialIsIssuedValidatedAndRevokedByDex(t *testing.T) {
	runtime := newMemoryIssuer(t)

	if err := runtime.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close(context.Background()) })
	id := uuid.New()
	credential, err := runtime.CreateMachineCredential(t.Context(), id)
	if err != nil {
		t.Fatal("Dex machine grant failed")
	}
	for range 2 {
		got, err := runtime.MachineTokenID(t.Context(), string(credential.AccessToken.Bytes()))
		if err != nil || got != id {
			t.Fatal("Dex introspection rejected its own machine token")
		}
	}
	if _, err := runtime.MachineTokenID(t.Context(), "izn_sa_"+uuid.NewString()+"."+uuid.NewString()); !errors.Is(err, serviceaccount.ErrBearerAuthentication) {
		t.Fatal("malformed bearer did not retain its authentication rejection")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := runtime.MachineTokenID(canceled, string(credential.AccessToken.Bytes())); !errors.Is(err, serviceaccount.ErrBearerUnavailable) {
		t.Fatal("failed issuer request did not retain its availability category")
	}
	if err := runtime.RevokeMachineCredential(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	// Dex reports a deleted access-token client as an internal introspection
	// failure. Preserve that availability category while still rejecting it.
	if _, err := runtime.MachineTokenID(t.Context(), string(credential.AccessToken.Bytes())); !errors.Is(err, serviceaccount.ErrBearerUnavailable) {
		t.Fatal("deleted Dex client did not fail closed as issuer unavailable")
	}
}

func TestMachineTokenIDWithUnavailableIssuer(t *testing.T) {
	runtime := &Runtime{}
	if _, err := runtime.MachineTokenID(t.Context(), uuid.NewString()); !errors.Is(err, serviceaccount.ErrBearerUnavailable) {
		t.Fatal("unavailable issuer did not retain its availability category")
	}
	if _, err := runtime.MachineTokenID(t.Context(), strings.Repeat("x", 16385)); !errors.Is(err, serviceaccount.ErrBearerAuthentication) {
		t.Fatal("oversized bearer did not retain its authentication rejection")
	}
}

func TestBootstrapMachineCredentialUsesSuppliedSecretWithoutRotation(t *testing.T) {
	runtime := newMemoryIssuer(t)

	if err := runtime.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close(context.Background()) })
	id := uuid.New()
	secret := []byte(rand.Text() + "+%:& é" + rand.Text())
	for range 2 {
		if err := runtime.EnsureMachineCredential(t.Context(), id, secret); err != nil {
			t.Fatal(err)
		}
	}
	if err := runtime.EnsureMachineCredential(t.Context(), id, []byte(rand.Text()+rand.Text())); err == nil {
		t.Fatal("bootstrap rotated an existing credential")
	}
	client, err := runtime.backchannelClient()
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, runtime.IssuerURL()+"/token", strings.NewReader(url.Values{"grant_type": {"client_credentials"}, "scope": {"openid"}}.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.SetBasicAuth(url.QueryEscape(machineClientPrefix+id.String()), url.QueryEscape(string(secret)))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal("bootstrap client-credentials request failed")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		t.Fatal("Dex rejected the supplied bootstrap secret")
	}
	var issued struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(response.Body).Decode(&issued); err != nil {
		t.Fatal("Dex did not return a token")
	}
	if tokenID, err := runtime.MachineTokenID(t.Context(), issued.AccessToken); err != nil || tokenID != id {
		t.Fatal("bootstrap token failed normal machine introspection")
	}
}
