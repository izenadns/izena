//go:build integration

package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/migrations"
)

func auditChoicePool(t *testing.T) (*db.Pool, string) {
	t.Helper()
	databaseURL := os.Getenv("IZENA_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Fatal("IZENA_TEST_DATABASE_URL is required")
	}
	pool, err := db.NewPool(databaseURL, config.DatabaseConfig{MaxConns: 4, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute, StartupTimeout: 20 * time.Second, QueryTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	if err := migrations.NewRunnerWithTimeout(pool, 20*time.Second).Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	return pool, databaseURL
}

func TestAuditFilterChoicesPostgreSQLHistoryAndContext(t *testing.T) {
	pool, _ := auditChoicePool(t)
	tx, err := pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	ctx := db.WithTransaction(t.Context(), tx)
	environmentID, otherEnvironmentID := uuid.New(), uuid.New()
	now := time.Now().UTC().Truncate(time.Microsecond)
	for _, id := range []uuid.UUID{environmentID, otherEnvironmentID} {
		if _, err := pool.CreateEnvironment(ctx, db.EnvironmentRecord{ID: id, Name: id.String(), CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	serverA, serverB, actorID := uuid.New(), uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{serverA, serverB} {
		if _, err := pool.CreateServer(ctx, db.ServerRecord{ID: id, EnvironmentID: environmentID, Name: id.String(), ProviderID: "powerdns-authoritative", TargetKey: "fixture", Settings: map[string]string{"base_url": "http://127.0.0.1", "server_id": "localhost"}, EncryptedSecrets: map[string]db.ServerSecret{"api_key": {Version: 1, Nonce: []byte{1}, Ciphertext: []byte{1}}}, CreatedAt: now, UpdatedAt: now, ConfigurationUpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.CreateUser(ctx, db.UserRecord{ID: actorID, Email: actorID.String() + "@example.test", NormalizedEmail: actorID.String() + "@example.test", DisplayName: "Deleted actor", Status: "active", IdentityProvider: "local", IdentityProviderKind: "local"}); err != nil {
		t.Fatal(err)
	}
	authorizer, err := authz.NewRequestAuthorizer(allowEnvironmentChecker{allowed: true}, allowEnvironmentChecker{}, pool.ActiveAPIToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(pool, authorizer)
	if err != nil {
		t.Fatal(err)
	}
	seed := func(event db.AuditEventRecord, details map[string]string) {
		t.Helper()
		event.ID, event.RequestID = uuid.New(), uuid.NewString()
		if event.EnvironmentID == nil {
			event.EnvironmentID = &environmentID
		}
		if event.ResourceType == "" {
			event.ResourceType = "rrset"
		}
		completed := event.CreatedAt.Add(time.Second)
		event.CompletedAt = &completed
		event.Details, _ = json.Marshal(details)
		if _, err := pool.CreateAuditEvent(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	needle := "needle-" + uuid.NewString()
	zoneOne, zoneTwo := "one.example.", "two.example."
	actorName, detachedServerName, liveServerName := strings.Repeat("界", 200), strings.Repeat("🟢", 200), strings.Repeat("測", 200)
	seed(db.AuditEventRecord{ActorKind: "user", ActorID: &actorID, ServerID: &serverA, Action: "rrset.replace", Status: "succeeded", ZoneID: &zoneOne, CreatedAt: now.Add(-2 * time.Hour)}, map[string]string{"resource_name": needle, "actor_name": "Early actor", "actor_email": "old@example.test", "server_id": serverA.String(), "server_name": "Old primary"})
	seed(db.AuditEventRecord{ActorKind: "user", ActorID: &actorID, ServerID: &serverB, Action: "zone.create", Status: "failed", ResourceType: "zone", ZoneID: &zoneTwo, CreatedAt: now.Add(-time.Hour)}, map[string]string{"actor_name": actorName, "actor_email": "new@example.test", "server_id": serverB.String(), "server_name": "Secondary"})
	// The same UUID in another actor namespace must remain a different choice.
	seed(db.AuditEventRecord{ActorKind: "service_account", ActorID: &actorID, ServerID: &serverA, Action: "rrset.replace", Status: "failed", ZoneID: &zoneOne, CreatedAt: now.Add(-90 * time.Minute)}, map[string]string{"resource_name": needle, "actor_name": "Historical automation", "server_id": serverA.String(), "server_name": detachedServerName})
	seed(db.AuditEventRecord{ActorKind: "system", ServerID: &serverB, Action: "server.test", Status: "succeeded", ResourceType: "server", CreatedAt: now.Add(-30 * time.Minute)}, map[string]string{"resource_name": needle, "server_id": serverB.String(), "server_name": liveServerName})
	seed(db.AuditEventRecord{EnvironmentID: &otherEnvironmentID, ActorKind: "user", ActorID: &actorID, Action: "rrset.replace", Status: "succeeded", CreatedAt: now}, map[string]string{"actor_name": "Another environment label", "resource_name": needle})
	if err := pool.DeleteUser(ctx, actorID); err != nil {
		t.Fatal(err)
	}
	if err := pool.DeleteServer(ctx, environmentID, serverA); err != nil {
		t.Fatal(err)
	}
	from, to := now.Add(-3*time.Hour), now.Add(time.Minute)
	base := Filter{ActorID: &actorID, ActorKind: "user", ServerID: &serverA, Action: "rrset.replace", Status: "succeeded", ZoneID: zoneOne, ResourceType: "rrset", Query: needle, CreatedAfter: &from, CreatedBefore: &to}
	check := func(dimension ChoiceDimension, filter Filter, want []string) FilterChoicePage {
		t.Helper()
		page, err := service.FilterChoices(ctx, authz.User(uuid.NewString()), environmentID, ChoiceFilter{Dimension: dimension, Filter: filter})
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Items) != len(want) {
			t.Fatalf("dimension=%s got=%+v want=%v", dimension, page.Items, want)
		}
		for i, value := range want {
			if page.Items[i].Value != value {
				t.Fatalf("dimension=%s got=%+v want=%v", dimension, page.Items, want)
			}
		}
		return page
	}
	actorFilter := base
	actorFilter.Status = "failed"
	check(ChoiceActor, actorFilter, []string{"service_account:" + actorID.String()})
	actorPage := check(ChoiceActor, base, []string{"user:" + actorID.String()})
	if actorPage.Items[0].Label != actorName+" (new@example.test)" {
		t.Fatalf("historical label ignored newer authorized snapshot or leaked other environment: %+v", actorPage)
	}
	actionFilter := base
	actionFilter.Action = "zone.create"
	check(ChoiceAction, actionFilter, []string{"rrset.replace"})
	serverFilter := base
	serverFilter.ServerID = &serverB
	serverPage := check(ChoiceServer, serverFilter, []string{serverA.String()})
	if serverPage.Items[0].Label != detachedServerName {
		t.Fatalf("detached server lost its latest historical label: %+v", serverPage)
	}
	liveServerPage := check(ChoiceServer, Filter{ActorKind: "system", Action: "server.test", Query: needle}, []string{serverB.String()})
	if liveServerPage.Items[0].Label != liveServerName {
		t.Fatalf("live server lost its latest historical label: %+v", liveServerPage)
	}
	statusFilter := base
	statusFilter.Status = "failed"
	check(ChoiceStatus, statusFilter, []string{"succeeded"})
	for _, exclude := range []Filter{
		{Query: "absent-" + needle}, {Query: needle, ZoneID: "absent.example."},
		{Query: needle, ResourceType: "absent"}, {Query: needle, CreatedAfter: &to},
	} {
		check(ChoiceActor, exclude, nil)
	}
	for _, test := range []struct {
		kind, actorName, serverName string
	}{
		{"user", "Early actor", "Old primary"},
		{"service_account", "Historical automation", detachedServerName},
	} {
		filter := base
		filter.ActorKind, filter.Status = test.kind, ""
		page, err := service.List(ctx, authz.User(uuid.NewString()), environmentID, filter)
		if err != nil || len(page.Items) != 1 {
			t.Fatalf("actor kind=%q events=%d err=%v", test.kind, len(page.Items), err)
		}
		event := page.Items[0]
		if event.EnvironmentID == nil || *event.EnvironmentID != environmentID || event.ServerID == nil || *event.ServerID != serverA || event.ActorID == nil || *event.ActorID != actorID {
			t.Fatalf("actor kind=%q lost stored identities after deletion: %#v", test.kind, event)
		}
		if event.Details["actor_name"] != test.actorName || event.Details["server_name"] != test.serverName {
			t.Fatalf("actor kind=%q lost its original display snapshots: %#v", test.kind, event.Details)
		}
	}
	check(ChoiceActor, Filter{ActorKind: "system", Action: "server.test", Query: needle}, []string{"system"})
	createdServerID := uuid.New()
	creationName := "Created server " + uuid.NewString()
	handle, err := service.Writer().Start(ctx, Input{
		EnvironmentID: &environmentID, Actor: authz.Principal{Kind: authz.PrincipalSystem},
		Action: ActionServerCreate, ResourceType: "server", RequestID: uuid.NewString(),
	})
	if err != nil {
		t.Fatal(err)
	}
	started, err := service.List(ctx, authz.User(uuid.NewString()), environmentID, Filter{Action: string(ActionServerCreate)})
	if err != nil || len(started.Items) != 1 || started.Items[0].ServerID != nil || started.Items[0].Details["server_id"] != "" {
		t.Fatalf("creation before its result = %+v, err=%v; want no server identity yet", started, err)
	}
	failedHandle, err := service.Writer().Start(ctx, Input{
		EnvironmentID: &environmentID, Actor: authz.Principal{Kind: authz.PrincipalSystem},
		Action: ActionServerCreate, ResourceType: "server", RequestID: uuid.NewString(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Writer().Finalize(ctx, failedHandle, StatusFailed, "operation_failed", Completion{}); err != nil {
		t.Fatal(err)
	}
	failed, err := service.List(ctx, authz.User(uuid.NewString()), environmentID, Filter{Action: string(ActionServerCreate), Status: string(StatusFailed)})
	if err != nil || len(failed.Items) != 1 || failed.Items[0].ServerID != nil || failed.Items[0].Details["server_id"] != "" {
		t.Fatalf("failed creation = %+v, err=%v; want no unknown server identity", failed, err)
	}
	if _, err := pool.CreateServer(ctx, db.ServerRecord{ID: createdServerID, EnvironmentID: environmentID, Name: creationName, ProviderID: "powerdns-authoritative", TargetKey: "fixture", Settings: map[string]string{"base_url": "http://127.0.0.1", "server_id": "localhost"}, EncryptedSecrets: map[string]db.ServerSecret{"api_key": {Version: 1, Nonce: []byte{1}, Ciphertext: []byte{1}}}, CreatedAt: now, UpdatedAt: now, ConfigurationUpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := service.Writer().Finalize(ctx, handle, StatusSucceeded, "", Completion{
		ServerID: &createdServerID, Details: map[string]string{"server_id": createdServerID.String(), "server_name": creationName},
	}); err != nil {
		t.Fatal(err)
	}
	if err := pool.DeleteServer(ctx, environmentID, createdServerID); err != nil {
		t.Fatal(err)
	}
	resourceID, unrelatedActorID := createdServerID.String(), uuid.New()
	seed(db.AuditEventRecord{ActorKind: "user", ActorID: &unrelatedActorID, Action: string(ActionUserUpdate), ResourceType: "user", ResourceID: &resourceID, Status: "failed", CreatedAt: now}, map[string]string{"resource_name": creationName})
	created, err := service.List(ctx, authz.User(uuid.NewString()), environmentID, Filter{ServerID: &createdServerID})
	if err != nil || len(created.Items) != 1 || created.Items[0].ID != handle.ID {
		t.Fatalf("created-server filter = %+v, err=%v; want only its creation, not a same-id user resource", created, err)
	}
	if created.Items[0].ServerID == nil || *created.Items[0].ServerID != createdServerID || created.Items[0].Details["server_id"] != createdServerID.String() || created.Items[0].Details["server_name"] != creationName {
		t.Fatalf("creation lost its finalized identity after deletion: %#v", created.Items[0])
	}
	createdChoice := check(ChoiceServer, Filter{Action: string(ActionServerCreate)}, []string{createdServerID.String()})
	if createdChoice.Items[0].Label != creationName {
		t.Fatalf("created-server choice = %+v; want its finalized name", createdChoice)
	}
	check(ChoiceAction, Filter{ServerID: &createdServerID}, []string{string(ActionServerCreate)})
	check(ChoiceActor, Filter{ServerID: &createdServerID}, []string{"system"})
	verifyHistoricalChoiceLabels(t, tx, ctx, service, environmentID, now, seed)
	verifyHistoricalChoicePagination(t, ctx, service, environmentID, now, seed)
}

func verifyHistoricalChoiceLabels(t *testing.T, tx *db.Transaction, ctx context.Context, service *Service, environmentID uuid.UUID, now time.Time, seed func(db.AuditEventRecord, map[string]string)) {
	t.Helper()
	historicalActor, targetActor := uuid.New(), uuid.New()
	tag := "snapshot-" + uuid.NewString()
	seed(db.AuditEventRecord{ActorKind: "user", ActorID: &historicalActor, Action: "user.update", Status: "succeeded", CreatedAt: now}, map[string]string{"resource_name": tag, "actor_name": "Historical actor", "actor_email": "history@example.test"})
	seed(db.AuditEventRecord{ActorKind: "user", ActorID: &targetActor, Action: "user.create", Status: "succeeded", CreatedAt: now}, map[string]string{"resource_name": tag, "user_id": historicalActor.String(), "user_name": "Target must not label actor", "user_email": "target@example.test"})
	// Insert an invalid display snapshot without weakening the
	// production insert adapter. The transaction is rolled back by the test.
	completed := now.Add(2 * time.Second)
	_, err := tx.Exec(ctx, `insert into izena.audit_events (id,environment_id,actor_kind,actor_id,action,resource_type,status,request_id,details,created_at,completed_at) values ($1,$2,'user',$3,'user.update','user','succeeded',$4,$5,$6,$7)`, uuid.New(), environmentID, historicalActor, uuid.NewString(), json.RawMessage(fmt.Sprintf(`{"actor_name":"line\nbreak","actor_email":" ","user_id":%q,"user_name":"Affected user","user_email":"target@example.test"}`, historicalActor.String())), now.Add(time.Second), completed)
	if err != nil {
		t.Fatal(err)
	}
	page, err := service.FilterChoices(ctx, authz.User(uuid.NewString()), environmentID, ChoiceFilter{Dimension: ChoiceActor, Filter: Filter{Query: tag}})
	if err != nil || len(page.Items) != 2 {
		t.Fatalf("historical choices=%+v err=%v", page, err)
	}
	labels := map[string]string{}
	for _, item := range page.Items {
		labels[item.Value] = item.Label
	}
	if labels["user:"+historicalActor.String()] != "Historical actor (history@example.test)" || labels["user:"+targetActor.String()] != "user:"+targetActor.String() {
		t.Fatalf("actor provenance/unsafe snapshot failed: %+v", labels)
	}
}

func verifyHistoricalChoicePagination(t *testing.T, ctx context.Context, service *Service, environmentID uuid.UUID, now time.Time, seed func(db.AuditEventRecord, map[string]string)) {
	t.Helper()
	tag := "bulk-" + uuid.NewString()
	original := make(map[string]bool)
	for index := 1; index <= 151; index++ {
		id := uuid.MustParse(fmt.Sprintf("10000000-0000-0000-0000-%012x", index))
		original["user:"+id.String()] = false
		seed(db.AuditEventRecord{ActorKind: "user", ActorID: &id, Action: "rrset.replace", Status: "succeeded", CreatedAt: now.Add(-365 * 24 * time.Hour)}, map[string]string{"resource_name": tag, "actor_name": fmt.Sprintf("Historical actor %03d", index)})
	}
	filter := ChoiceFilter{Dimension: ChoiceActor, Filter: Filter{Query: tag}}
	for pageIndex := 0; ; pageIndex++ {
		page, err := service.FilterChoices(ctx, authz.User(uuid.NewString()), environmentID, filter)
		if err != nil || len(page.Items) > 100 {
			t.Fatalf("choice page=%+v err=%v", page, err)
		}
		for _, item := range page.Items {
			if original[item.Value] {
				t.Fatalf("duplicate choice across keyset pages: %s", item.Value)
			}
			original[item.Value] = true
		}
		if pageIndex == 0 {
			id := uuid.MustParse("00000000-0000-0000-0000-000000000001")
			seed(db.AuditEventRecord{ActorKind: "user", ActorID: &id, Action: "rrset.replace", Status: "succeeded", CreatedAt: now}, map[string]string{"resource_name": tag, "actor_name": "Concurrent actor before cursor"})
		}
		if page.NextCursor == "" {
			break
		}
		if pageIndex > 2 {
			t.Fatal("choice cursor did not terminate")
		}
		filter.Cursor = page.NextCursor
	}
	for value, found := range original {
		if !found {
			t.Fatalf("historical actor missing beyond first page: %s", value)
		}
	}
}

func TestAuditChoiceAuthorizationUsesRealCredentialCeiling(t *testing.T) {
	pool, databaseURL := auditChoicePool(t)
	runtime, err := authz.NewRuntime(pool, databaseURL, 20*time.Second, allowEnvironmentChecker{})
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close(context.Background()) })
	authorization, err := runtime.Adapter()
	if err != nil {
		t.Fatal(err)
	}
	authorizer, err := authz.NewRequestAuthorizer(authorization, allowEnvironmentChecker{}, pool.ActiveAPIToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(pool, authorizer)
	if err != nil {
		t.Fatal(err)
	}
	principal := authz.User(uuid.NewString())
	principal.CredentialID = uuid.NewString()
	environmentID, otherEnvironmentID := uuid.NewString(), uuid.NewString()
	environmentUUID := uuid.MustParse(environmentID)
	now := time.Now()
	if _, err := pool.CreateEnvironment(t.Context(), db.EnvironmentRecord{ID: environmentUUID, Name: environmentID, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.DeleteEnvironment(context.Background(), environmentUUID) })
	if err := authorization.Ensure(t.Context(), authz.User(principal.ID), authz.RelationViewer, authz.Environment(environmentID)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = authorization.Delete(context.Background(), authz.User(principal.ID), authz.RelationViewer, authz.Environment(environmentID))
	})
	userID := uuid.MustParse(principal.ID)
	email := principal.ID + "@example.test"
	if _, err := pool.CreateUser(t.Context(), db.UserRecord{ID: userID, Email: email, NormalizedEmail: email, DisplayName: "Scope owner", Status: "active", IdentityProvider: "local", IdentityProviderKind: "local"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.DeleteUser(context.Background(), userID) })
	encodeScope := func(id string) json.RawMessage {
		t.Helper()
		value, err := json.Marshal([]authz.CredentialGrant{{EnvironmentID: id, Role: authz.RelationViewer}})
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	tokenID := uuid.MustParse(principal.CredentialID)
	if _, err := pool.CreateAPIToken(t.Context(), db.APITokenRecord{Status: db.APITokenActive, ID: tokenID, UserID: userID, Name: "scoped", CreatedAt: time.Now(), Grants: encodeScope(otherEnvironmentID)}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.DeleteAPIToken(context.Background(), tokenID) })
	if _, err := service.FilterChoices(t.Context(), principal, uuid.MustParse(environmentID), ChoiceFilter{Dimension: ChoiceActor}); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("credential ceiling failed closed: %v", err)
	}
	if _, err := service.List(t.Context(), principal, uuid.MustParse(environmentID), Filter{}); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("choice/list credential authorization diverged: %v", err)
	}
	if _, err := pool.ReplaceAPITokenGrants(t.Context(), tokenID, encodeScope(environmentID)); err != nil {
		t.Fatal(err)
	}
	if _, err := service.FilterChoices(t.Context(), principal, uuid.MustParse(environmentID), ChoiceFilter{Dimension: ChoiceActor}); err != nil {
		t.Fatalf("matching credential ceiling unexpectedly denied: %v", err)
	}
	if _, err := service.SystemFilterChoices(t.Context(), principal, ChoiceFilter{Dimension: ChoiceActor}); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("environment credential reached global choices: %v", err)
	}

	// PostgreSQL can finish deletion while OpenFGA cleanup is still pending.
	if err := pool.DeleteEnvironment(t.Context(), environmentUUID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.FilterChoices(t.Context(), principal, environmentUUID, ChoiceFilter{Dimension: ChoiceActor}); !errors.Is(err, authz.ErrNotFound) {
		t.Fatalf("deleted environment choices = %v, want not found", err)
	}
	if _, err := service.List(t.Context(), principal, environmentUUID, Filter{}); !errors.Is(err, authz.ErrNotFound) {
		t.Fatalf("deleted environment audit = %v, want not found", err)
	}
}
