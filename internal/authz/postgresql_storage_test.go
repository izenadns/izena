package authz

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgxpool"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/openfga/pkg/storage"
	"github.com/openfga/openfga/pkg/storage/memory"
)

func TestPostgreSQLCommitError(t *testing.T) {
	for _, test := range []struct {
		tag  string
		err  error
		want commitOutcome
	}{
		{"COMMIT", io.EOF, commitSucceeded},
		{"ROLLBACK", io.EOF, commitFailed},
		{"", io.EOF, commitUnconfirmed},
		{"", &pgconn.PgError{SeverityUnlocalized: "ERROR", Code: "23514"}, commitFailed},
		{"", &pgconn.PgError{SeverityUnlocalized: "FATAL", Code: "25P03"}, commitFailed},
		{"", &pgconn.PgError{SeverityUnlocalized: "FATAL", Code: "57P01"}, commitUnconfirmed},
		{"", &pgconn.PgError{SeverityUnlocalized: "ERROR", Code: "40003"}, commitUnconfirmed},
		{"", &pgconn.PgError{SeverityUnlocalized: "ERROR", Code: "08006"}, commitUnconfirmed},
	} {
		if got := classifyCommitError(test.tag, test.err); got != test.want {
			t.Errorf("tag %q, error %v: got %v, want %v", test.tag, test.err, got, test.want)
		}
	}
}

func TestCancelOpenFGAInitialPing(t *testing.T) {
	config, err := pgxpool.ParseConfig("postgres://fixture@127.0.0.1/fixture?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	client, peer := net.Pipe()
	defer func() {
		_ = client.Close()
		_ = peer.Close()
	}()
	config.ConnConfig.DialFunc = func(context.Context, string, string) (net.Conn, error) { return client, nil }
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		store, err := openDatastore(ctx, config, 10*time.Second)
		if store != nil {
			store.Close()
		}
		done <- err
	}()

	// Complete the handshake but leave the constructor's first ping unanswered.
	if err := peer.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	server := pgproto3.NewBackend(peer, peer)
	if _, err := server.ReceiveStartupMessage(); err != nil {
		t.Fatal(err)
	}
	server.Send(&pgproto3.AuthenticationOk{})
	server.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	if err := server.Flush(); err != nil {
		t.Fatal(err)
	}
	if _, err := server.Receive(); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("canceled startup returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled startup waited on the OpenFGA ping")
	}
	if _, err := server.Receive(); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("stalled connection was retained: %v", err)
	}
}

func TestDecisionCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, peer := net.Pipe()
		defer func() {
			_ = conn.Close()
			_ = peer.Close()
		}()
		watcher := decisionWatcher{pgconn.DeadlineContextWatcherHandler{Conn: conn}}
		check := func(ctx context.Context, want time.Duration) {
			t.Helper()
			branch, cancel := context.WithCancel(ctx)
			cancel()
			start := time.Now()
			watcher.HandleCancel(branch)
			defer watcher.HandleUnwatchAfterCancel()
			if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal(err)
			}
			if got := time.Since(start); got != want {
				t.Errorf("socket blocked for %v after cancellation, want %v", got, want)
			}
		}

		// A redundant read may finish, but never beyond its caller's budget.
		caller, cancel := context.WithCancel(t.Context())
		decision := decisionContext(caller)
		check(decision, 5*time.Millisecond)
		cancel()
		check(decision, 0)
		request, end := context.WithTimeout(t.Context(), time.Millisecond)
		check(decisionContext(request), time.Millisecond)

		// Neither expired calls nor operations outside a decision get extra time.
		end()
		check(decisionContext(request), 0)
		check(t.Context(), 0)
	})
}

type decisionProbe struct {
	storage.OpenFGADatastore
	caller   context.Context
	observed atomic.Bool
}

func (p *decisionProbe) ReadUserTuple(ctx context.Context, store string, filter storage.ReadUserTupleFilter, opts storage.ReadUserTupleOptions) (*openfgav1.Tuple, error) {
	if caller, ok := ctx.Value(decisionCallerKey{}).(context.Context); ok && caller.Done() == p.caller.Done() {
		p.observed.Store(true)
	}
	return p.OpenFGADatastore.ReadUserTuple(ctx, store, filter, opts)
}

func TestDecisionPreservesCallerThroughOpenFGA(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	probe := &decisionProbe{OpenFGADatastore: memory.New(), caller: ctx}
	adapter := testAdapterWithStorage(t, probe, activeTestPrincipals{})
	admin := User(uuid.New())
	if err := adapter.EnsureGlobalAdministrator(t.Context(), admin); err != nil {
		t.Fatal(err)
	}
	if role, err := adapter.ResourceRole(ctx, admin, System(), RelationAdmin); err != nil || role != RelationAdmin {
		t.Fatalf("administrator decision = %q, %v", role, err)
	}
	if !probe.observed.Load() {
		t.Fatal("OpenFGA tuple reads lost the original decision caller")
	}

	probe.observed.Store(false)
	viewer, env := User(uuid.New()), uuid.New()
	if err := adapter.ChangeEnvironmentGrant(t.Context(), viewer, "", RelationViewer, env, nil, nil); err != nil {
		t.Fatal(err)
	}
	item := Item(env, ResourceTarget{Parent: testParent(uuid.New()), ItemID: "one/item"})
	if role, err := adapter.ResourceRole(ctx, viewer, item, RelationViewer); err != nil || role != RelationViewer {
		t.Fatalf("viewer decision = %q, %v", role, err)
	}
	if !probe.observed.Load() {
		t.Fatal("OpenFGA tuple reads lost the original decision caller")
	}
}
