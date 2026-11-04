package main

import (
	"context"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/serviceaccount"
)

type httpCredentialAuthority struct{ id uuid.UUID }

func (f httpCredentialAuthority) MachineTokenID(context.Context, string) (uuid.UUID, error) {
	return f.id, nil
}
func (httpCredentialAuthority) CreateMachineCredential(context.Context, uuid.UUID) (serviceaccount.MachineCredential, error) {
	return serviceaccount.MachineCredential{}, serviceaccount.ErrInvalidAPIToken
}
func (httpCredentialAuthority) RevokeMachineCredential(context.Context, uuid.UUID) error { return nil }
