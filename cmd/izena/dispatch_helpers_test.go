package main

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

type testDispatches struct{}

func (testDispatches) CheckDNSDispatch(context.Context, uuid.UUID, string) error { return nil }
func (testDispatches) BeginDNSDispatch(context.Context, *db.DNSDispatch) error   { return nil }
func (testDispatches) SendDNSDeletion(context.Context, db.DNSDispatch) error     { return nil }
func (testDispatches) FinishDNSDispatch(ctx context.Context, _ db.DNSDispatch, _ bool, _ string, finalize func(context.Context) error) (time.Time, error) {
	return time.Now(), finalize(ctx)
}

const testZoneContext = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
