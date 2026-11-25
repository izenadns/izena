package dex

import (
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/serviceaccount"
)

func TestMachineTokenIDDistinguishesRejectionFromIssuerFailure(t *testing.T) {
	issuer := newMemoryIssuer(t)
	if _, err := issuer.MachineTokenID(t.Context(), "invalid token"); !errors.Is(err, serviceaccount.ErrBearerUnavailable) {
		t.Fatalf("unstarted issuer should be unavailable: %v", err)
	}
	if err := issuer.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = issuer.Close(t.Context()) })
	if _, err := issuer.MachineTokenID(t.Context(), "invalid token"); !errors.Is(err, serviceaccount.ErrBearerAuthentication) {
		t.Fatalf("invalid token should be rejected: %v", err)
	}
	if _, err := (&Runtime{}).MachineTokenID(t.Context(), strings.Repeat("x", (16<<10)+1)); !errors.Is(err, serviceaccount.ErrBearerAuthentication) {
		t.Fatal("oversized bearer was not rejected before calling Dex")
	}
}

func TestBootstrapMachineCredentialUsesSuppliedSecretWithoutRotation(t *testing.T) {
	runtime := newMemoryIssuer(t)
	if err := runtime.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close(t.Context()) })
	store := runtime.currentIssuer().store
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
	if _, err := runtime.CreateMachineCredential(t.Context(), id); !errors.Is(err, ErrIssuerUnavailable) {
		t.Fatal("ordinary issuance must reject an existing client ID")
	}
	client, err := store.GetClient(t.Context(), machineClientPrefix+id.String())
	if err != nil || client.Secret != string(secret) {
		t.Fatal("bootstrap failed to preserve the configured Dex client secret")
	}
}
