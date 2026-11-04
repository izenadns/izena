package main

import (
	"context"
	"errors"
	"testing"
)

func TestDependencyReadinessChecksRequiredRuntimeDependencies(t *testing.T) {
	readiness := newDependencyReadiness(readinessPingerFake{}, readinessProbeFake{ready: true}, readinessProbeFake{ready: true})
	readiness.SetReady()
	if !readiness.ReadyContext(context.Background()) {
		t.Fatal("dependency readiness = false, want true")
	}

	readiness = newDependencyReadiness(readinessPingerFake{err: errors.New("database unavailable")}, readinessProbeFake{ready: true}, readinessProbeFake{ready: true})
	readiness.SetReady()
	if readiness.ReadyContext(context.Background()) {
		t.Fatal("database failure was reported ready")
	}

	readiness = newDependencyReadiness(readinessPingerFake{}, readinessProbeFake{ready: false}, readinessProbeFake{ready: true})
	readiness.SetReady()
	if readiness.ReadyContext(context.Background()) {
		t.Fatal("authorization failure was reported ready")
	}

	readiness = newDependencyReadiness(readinessPingerFake{}, readinessProbeFake{ready: true}, readinessProbeFake{ready: false})
	readiness.SetReady()
	if readiness.ReadyContext(context.Background()) {
		t.Fatal("authentication failure was reported ready")
	}
}
