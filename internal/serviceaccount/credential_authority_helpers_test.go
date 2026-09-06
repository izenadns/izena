package serviceaccount

import (
	"context"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/secrets"
)

type fakeCredentialAuthority struct {
	tokens      map[string]uuid.UUID
	calls       int
	createCalls int
	err         error
}

func (f *fakeCredentialAuthority) CreateMachineCredential(_ context.Context, id uuid.UUID) (MachineCredential, error) {
	f.createCalls++
	if f.err != nil {
		return MachineCredential{}, f.err
	}
	token := uuid.NewString()
	f.tokens[token] = id
	return MachineCredential{AccessToken: secrets.NewSecret([]byte(token)), ClientID: id.String(), ClientSecret: secrets.NewSecret([]byte(uuid.NewString())), TokenEndpoint: "https://dex.example.test/token"}, nil //nolint:gosec // every fake credential is generated randomly per call
}
func (f *fakeCredentialAuthority) RevokeMachineCredential(_ context.Context, id uuid.UUID) error {
	if f.err != nil {
		return f.err
	}
	for token, value := range f.tokens {
		if value == id {
			delete(f.tokens, token)
		}
	}
	return nil
}
func (f *fakeCredentialAuthority) MachineTokenID(_ context.Context, raw string) (uuid.UUID, error) {
	f.calls++
	if f.err != nil {
		return uuid.Nil, f.err
	}
	id, ok := f.tokens[raw]
	if !ok {
		return uuid.Nil, ErrBearerAuthentication
	}
	return id, nil
}
