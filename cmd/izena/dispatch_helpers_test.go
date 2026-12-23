package main

import (
	"context"
	"strings"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/server"
)

type testDispatches struct{}

func (testDispatches) BeginDNSDispatch(context.Context, uuid.UUID, uuid.UUID, db.DispatchKind, string) error {
	return nil
}
func (testDispatches) SendDNSDeletion(context.Context, uuid.UUID) error { return nil }
func (testDispatches) FinishDNSDispatch(ctx context.Context, _ uuid.UUID, _ db.DispatchOutcome, finalize func(context.Context) error) error {
	return finalize(ctx)
}

func (actionHandlerServerProvider) WithZoneWrite(ctx context.Context, _ authz.Principal, _, _ uuid.UUID, _ string, _ authz.Relation, run func(context.Context, server.WriteTarget) error) error {
	return run(locking.WithMutationLock(ctx), server.WriteTarget{Binding: strings.Repeat("A", 43)})
}
func (actionHandlerServerProvider) InvalidateZoneReads(context.Context, uuid.UUID, string) {}

func (budgetServerProvider) WithZoneWrite(ctx context.Context, _ authz.Principal, _, _ uuid.UUID, _ string, _ authz.Relation, run func(context.Context, server.WriteTarget) error) error {
	return run(locking.WithMutationLock(ctx), server.WriteTarget{Binding: strings.Repeat("A", 43)})
}
func (budgetServerProvider) InvalidateZoneReads(context.Context, uuid.UUID, string) {}

func (auditRRsetProvider) WithZoneWrite(ctx context.Context, _ authz.Principal, _, _ uuid.UUID, _ string, _ authz.Relation, run func(context.Context, server.WriteTarget) error) error {
	return run(locking.WithMutationLock(ctx), server.WriteTarget{Binding: strings.Repeat("A", 43)})
}
func (auditRRsetProvider) InvalidateZoneReads(context.Context, uuid.UUID, string) {}
