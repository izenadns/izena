//go:build integration

package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
)

func auditChoicePool(t *testing.T, databaseURL string) *db.Pool {
	t.Helper()
	pool, err := db.NewPool(databaseURL, config.DatabaseConfig{MaxConns: 4, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute, StartupTimeout: 20 * time.Second, QueryTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	if err := pool.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	return pool
}

func TestAuditFilterChoicesHistoryAndContext(t *testing.T) {
	pool := auditChoicePool(t, os.Getenv("IZENA_TEST_DATABASE_URL"))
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
	serverA, serverB := uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{serverA, serverB} {
		if _, err := pool.CreateServer(ctx, db.ServerRecord{ID: id, EnvironmentID: environmentID, Name: id.String(), ProviderID: "fixture-rrsets", TargetKey: "fixture", Settings: map[string]string{"base_url": "http://127.0.0.1", "server_id": "localhost"}, EncryptedSecrets: map[string]db.ServerSecret{"api_key": {Version: 1, Nonce: []byte{1}, Ciphertext: []byte{1}}}, CreatedAt: now, UpdatedAt: now, ConfigurationUpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	service := testAuditService(t, pool, allowEnvironmentChecker{allowed: true})
	seed := func(event db.AuditEventRecord, details map[string]string) {
		t.Helper()
		event.ID, event.RequestID = uuid.New(), uuid.NewString()
		completed := event.CreatedAt.Add(time.Second)
		event.CompletedAt = &completed
		event.Details, _ = json.Marshal(details)
		if _, err := pool.CreateAuditEvent(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	actorID := uuid.New()
	email := actorID.String() + "@example.test"
	if _, err := pool.CreateUser(ctx, db.UserRecord{ID: actorID, Email: email, NormalizedEmail: email, DisplayName: "Deleted actor", Status: "active", IdentityProvider: "local"}); err != nil {
		t.Fatal(err)
	}
	needle := "needle-" + uuid.NewString()
	zoneOne, zoneTwo := "one.example.", "two.example."
	actorName, detachedServerName, liveServerName := strings.Repeat("界", 200), strings.Repeat("🟢", 200), strings.Repeat("測", 200)
	seed(db.AuditEventRecord{EnvironmentID: &environmentID, ActorKind: "user", ActorID: &actorID, ServerID: &serverA, Action: "rrset.replace", ResourceType: "rrset", Status: "succeeded", ZoneID: &zoneOne, CreatedAt: now.Add(-2 * time.Hour)}, map[string]string{"resource_name": needle, "actor_name": "Early actor", "actor_email": "old@example.test", "server_id": serverA.String(), "server_name": "Old primary"})
	seed(db.AuditEventRecord{EnvironmentID: &environmentID, ActorKind: "user", ActorID: &actorID, ServerID: &serverB, Action: "zone.create", Status: "failed", ResourceType: "zone", ZoneID: &zoneTwo, CreatedAt: now.Add(-time.Hour)}, map[string]string{"actor_name": actorName, "actor_email": "new@example.test", "server_id": serverB.String(), "server_name": "Secondary"})
	// The same UUID in another actor namespace must remain a different choice.
	seed(db.AuditEventRecord{EnvironmentID: &environmentID, ActorKind: "service_account", ActorID: &actorID, ServerID: &serverA, Action: "rrset.replace", ResourceType: "rrset", Status: "failed", ZoneID: &zoneOne, CreatedAt: now.Add(-90 * time.Minute)}, map[string]string{"resource_name": needle, "actor_name": "Historical automation", "server_id": serverA.String(), "server_name": detachedServerName})
	seed(db.AuditEventRecord{EnvironmentID: &environmentID, ActorKind: "system", ServerID: &serverB, Action: "server.test", Status: "succeeded", ResourceType: "server", CreatedAt: now.Add(-30 * time.Minute)}, map[string]string{"resource_name": needle, "server_id": serverB.String(), "server_name": liveServerName})
	seed(db.AuditEventRecord{EnvironmentID: &otherEnvironmentID, ActorKind: "user", ActorID: &actorID, Action: "rrset.replace", ResourceType: "rrset", Status: "succeeded", CreatedAt: now}, map[string]string{"actor_name": "Another environment label", "resource_name": needle})
	if err := pool.DeleteUser(ctx, actorID); err != nil {
		t.Fatal(err)
	}
	if err := pool.DeleteServer(ctx, environmentID, serverA); err != nil {
		t.Fatal(err)
	}
	admin := authz.User(uuid.New())
	from, to := now.Add(-3*time.Hour), now.Add(time.Minute)
	base := Filter{ActorID: &actorID, ActorKind: "user", ServerID: &serverA, Action: "rrset.replace", Status: "succeeded", ZoneID: zoneOne, ResourceType: "rrset", Query: needle, CreatedAfter: &from, CreatedBefore: &to}
	check := func(dimension ChoiceDimension, filter Filter, want []string) FilterChoicePage {
		t.Helper()
		page, err := service.FilterChoices(ctx, admin, environmentID, ChoiceFilter{Dimension: dimension, Filter: filter})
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
	for _, test := range []struct{ kind, status, label, originalName, originalEmail, serverName string }{
		{"user", "succeeded", actorName + " (new@example.test)", "Early actor", "old@example.test", "Old primary"},
		{"service_account", "failed", "Historical automation", "Historical automation", "", detachedServerName},
	} {
		filter := base
		filter.Status = test.status
		page := check(ChoiceActor, filter, []string{test.kind + ":" + actorID.String()})
		if page.Items[0].Label != test.label {
			t.Fatalf("actor choices for %s = %+v", test.status, page)
		}
		// Choice labels follow the latest safe snapshot. Events keep their original actor details.
		filter.ActorKind, filter.Status = test.kind, ""
		events, err := service.List(ctx, admin, environmentID, filter)
		if err != nil || len(events.Items) != 1 {
			t.Fatalf("actor kind=%q events=%d err=%v", test.kind, len(events.Items), err)
		}
		event := events.Items[0]
		if event.ActorKind != test.kind || event.ActorID == nil || *event.ActorID != actorID {
			t.Fatalf("actor kind=%q lost its stored identity after deletion: %#v", test.kind, event)
		}
		if event.Details["actor_name"] != test.originalName || event.Details["actor_email"] != test.originalEmail {
			t.Fatalf("actor kind=%q lost its original display snapshot: %#v", test.kind, event.Details)
		}
		if event.EnvironmentID == nil || *event.EnvironmentID != environmentID || event.ServerID == nil || *event.ServerID != serverA || event.Details["server_name"] != test.serverName {
			t.Fatalf("actor kind=%q lost its historical server scope: %#v", test.kind, event)
		}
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
	started, err := service.List(ctx, admin, environmentID, Filter{Action: string(ActionServerCreate)})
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
	failed, err := service.List(ctx, admin, environmentID, Filter{Action: string(ActionServerCreate), Status: string(StatusFailed)})
	if err != nil || len(failed.Items) != 1 || failed.Items[0].ServerID != nil || failed.Items[0].Details["server_id"] != "" {
		t.Fatalf("failed creation = %+v, err=%v; want no unknown server identity", failed, err)
	}
	if _, err := pool.CreateServer(ctx, db.ServerRecord{ID: createdServerID, EnvironmentID: environmentID, Name: creationName, ProviderID: "fixture-rrsets", TargetKey: "fixture", Settings: map[string]string{"base_url": "http://127.0.0.1", "server_id": "localhost"}, EncryptedSecrets: map[string]db.ServerSecret{"api_key": {Version: 1, Nonce: []byte{1}, Ciphertext: []byte{1}}}, CreatedAt: now, UpdatedAt: now, ConfigurationUpdatedAt: now}); err != nil {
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
	seed(db.AuditEventRecord{EnvironmentID: &environmentID, ActorKind: "user", ActorID: &unrelatedActorID, Action: string(ActionUserUpdate), ResourceType: "user", ResourceID: &resourceID, Status: "failed", CreatedAt: now}, map[string]string{"resource_name": creationName})
	created, err := service.List(ctx, admin, environmentID, Filter{ServerID: &createdServerID})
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
	verifyHistoricalChoiceLabels(t, pool, ctx, service, now, seed)
	verifyHistoricalChoicePagination(t, ctx, service, now, seed)
}

func verifyHistoricalChoiceLabels(t *testing.T, pool *db.Pool, ctx context.Context, service *Service, now time.Time, seed func(db.AuditEventRecord, map[string]string)) {
	t.Helper()
	historicalActor, targetActor := uuid.New(), uuid.New()
	tag := "snapshot-" + uuid.NewString()
	seed(db.AuditEventRecord{ActorKind: "user", ActorID: &historicalActor, Action: "user.update", ResourceType: "user", Status: "succeeded", CreatedAt: now}, map[string]string{"resource_name": tag, "actor_name": "Historical actor", "actor_email": "history@example.test"})
	seed(db.AuditEventRecord{ActorKind: "user", ActorID: &targetActor, Action: "user.create", ResourceType: "user", Status: "succeeded", CreatedAt: now}, map[string]string{"resource_name": tag, "user_id": historicalActor.String(), "user_name": "Target must not label actor", "user_email": "target@example.test"})
	seed(db.AuditEventRecord{ActorKind: "system", Action: "user.create", ResourceType: "user", Status: "succeeded", CreatedAt: now}, map[string]string{"resource_name": tag})
	// Insert an invalid display snapshot without weakening the
	// production insert adapter. The transaction is rolled back by the test.
	completed := now.Add(2 * time.Second)
	_, err := pool.CreateAuditEvent(ctx, db.AuditEventRecord{
		ID: uuid.New(), ActorKind: "user", ActorID: &historicalActor,
		Action: "user.update", ResourceType: "user", Status: "succeeded", RequestID: uuid.NewString(),
		Details:   json.RawMessage(fmt.Sprintf(`{"actor_name":"line\nbreak","actor_email":" ","user_id":%q,"user_name":"Affected user","user_email":"target@example.test"}`, historicalActor.String())),
		CreatedAt: now.Add(time.Second), CompletedAt: &completed,
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"user:" + historicalActor.String(): "Historical actor (history@example.test)",
		"user:" + targetActor.String():     "user:" + targetActor.String(),
		"system":                           "System",
	}
	page, err := service.SystemFilterChoices(ctx, authz.User(uuid.New()), ChoiceFilter{Dimension: ChoiceActor, Filter: Filter{Query: tag}})
	if err != nil || len(page.Items) != len(want) {
		t.Fatalf("historical choices=%+v err=%v", page, err)
	}
	labels := map[string]string{}
	for _, item := range page.Items {
		labels[item.Value] = item.Label
	}
	if !maps.Equal(labels, want) {
		t.Fatalf("historical actor labels = %+v, want %+v", labels, want)
	}
}

func verifyHistoricalChoicePagination(t *testing.T, ctx context.Context, service *Service, now time.Time, seed func(db.AuditEventRecord, map[string]string)) {
	t.Helper()
	tag := "bulk-" + uuid.NewString()
	original := make(map[string]bool)
	for index := 1; index <= 151; index++ {
		id := uuid.MustParse(fmt.Sprintf("10000000-0000-0000-0000-%012x", index))
		original["user:"+id.String()] = false
		seed(db.AuditEventRecord{ActorKind: "user", ActorID: &id, Action: "user.update", ResourceType: "user", Status: "succeeded", CreatedAt: now.Add(-365 * 24 * time.Hour)}, map[string]string{"resource_name": tag, "actor_name": fmt.Sprintf("Historical actor %03d", index)})
	}
	filter := ChoiceFilter{Dimension: ChoiceActor, Filter: Filter{Query: tag}}
	for pageIndex := 0; ; pageIndex++ {
		page, err := service.SystemFilterChoices(ctx, authz.User(uuid.New()), filter)
		if err != nil || len(page.Items) > 100 {
			t.Fatalf("choice page=%+v err=%v", page, err)
		}
		for _, item := range page.Items {
			if seen, expected := original[item.Value]; !expected || seen {
				t.Fatalf("unexpected or duplicate choice across keyset pages: %s", item.Value)
			}
			original[item.Value] = true
		}
		if pageIndex == 0 {
			id := uuid.MustParse("00000000-0000-0000-0000-000000000001")
			seed(db.AuditEventRecord{ActorKind: "user", ActorID: &id, Action: "user.update", ResourceType: "user", Status: "succeeded", CreatedAt: now}, map[string]string{"resource_name": tag, "actor_name": "Concurrent actor before cursor"})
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

func TestScopedAuditEventsAndChoicesUseRealOpenFGAGrants(t *testing.T) {
	databaseURL := os.Getenv("IZENA_TEST_DATABASE_URL")
	pool := auditChoicePool(t, databaseURL)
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
	authorizer, err := authz.NewRequestAuthorizer(authorization.ResourceRole, allowEnvironmentChecker{}.AllowsBrowserPrincipal, pool.ActiveAPIToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(pool, authorizer, authorization.ListEnvironmentPaths)
	if err != nil {
		t.Fatal(err)
	}

	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	environmentID := uuid.New()
	if _, err := pool.CreateEnvironment(ctx, db.EnvironmentRecord{ID: environmentID, Name: "Scoped audit", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.DeleteEnvironment(context.Background(), environmentID) })

	serverA, serverB := uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{serverA, serverB} {
		if _, err := pool.CreateServer(ctx, db.ServerRecord{
			ID: id, EnvironmentID: environmentID, Name: id.String(), ProviderID: "fixture-rrsets",
			TargetKey: "fixture-" + id.String(), Settings: map[string]string{"base_url": "http://127.0.0.1", "server_id": "localhost"},
			EncryptedSecrets: map[string]db.ServerSecret{"api_key": {Version: 1, Nonce: []byte{1}, Ciphertext: []byte{1}}},
			CreatedAt:        now, UpdatedAt: now, ConfigurationUpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		serverID := id
		t.Cleanup(func() { _ = pool.DeleteServer(context.Background(), environmentID, serverID) })
	}

	actorID, ownerID, scopedUserID := uuid.New(), uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{actorID, ownerID, scopedUserID} {
		email := id.String() + "@example.test"
		if _, err := pool.CreateUser(ctx, db.UserRecord{ID: id, Email: email, NormalizedEmail: email, DisplayName: "User " + id.String()[:8], Status: "active", IdentityProvider: "local"}); err != nil {
			t.Fatal(err)
		}
		userID := id
		t.Cleanup(func() { _ = pool.DeleteUser(context.Background(), userID) })
	}

	allowedZone, hiddenZone, otherServerZone := "allowed.example.", "hidden.example.", "other.example."
	seed := func(serverID *uuid.UUID, zoneID *string, action string, resourceType string, offset time.Duration, details map[string]string) {
		t.Helper()
		encoded, _ := json.Marshal(details)
		createdAt := now.Add(offset)
		if _, err := pool.CreateAuditEvent(ctx, db.AuditEventRecord{
			ID: uuid.New(), EnvironmentID: &environmentID, ServerID: serverID, ZoneID: zoneID,
			ActorKind: "user", ActorID: &actorID, Action: action, ResourceType: resourceType,
			Status: "succeeded", RequestID: uuid.NewString(), Details: encoded,
			CreatedAt: createdAt, CompletedAt: &createdAt,
		}); err != nil {
			t.Fatal(err)
		}
	}
	seed(&serverA, &allowedZone, "rrset.replace", "rrset", -4*time.Minute, map[string]string{"actor_name": "Allowed snapshot", "server_name": "Primary A"})
	seed(&serverA, &hiddenZone, "zone.update", "zone", -3*time.Minute, map[string]string{"actor_name": "Hidden zone snapshot", "server_name": "Primary A"})
	seed(&serverA, nil, "server.test", "server", -2*time.Minute, map[string]string{"actor_name": "Server snapshot", "server_name": "Primary A"})
	seed(&serverB, &otherServerZone, "rrset.delete", "rrset", -time.Minute, map[string]string{"actor_name": "Other server snapshot", "server_name": "Secondary B"})
	seed(nil, nil, "access.grant.create", "grant", 0, map[string]string{"actor_name": "Environment snapshot"})

	scopedPrincipal := authz.User(scopedUserID)
	target := authz.ZoneTarget{ServerID: serverA, ZoneID: allowedZone}
	if err := authorization.ChangeEnvironmentGrant(ctx, scopedPrincipal, "", authz.RelationViewer, environmentID, nil, []authz.ZoneTarget{target}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = authorization.ChangeEnvironmentGrant(context.Background(), scopedPrincipal, authz.RelationViewer, "", environmentID, []authz.ZoneTarget{target}, nil)
	})

	events, err := service.List(ctx, scopedPrincipal, environmentID, Filter{Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(events.Items) != 1 || events.Items[0].Action != "rrset.replace" || events.Items[0].ZoneID != allowedZone {
		t.Fatalf("selected-zone audit events = %+v, want only allowed.example. rrset.replace", events.Items)
	}

	serverChoices, err := service.FilterChoices(ctx, scopedPrincipal, environmentID, ChoiceFilter{Dimension: ChoiceServer})
	if err != nil || len(serverChoices.Items) != 1 || serverChoices.Items[0].Value != serverA.String() {
		t.Fatalf("selected-zone server choices = %+v, %v; want only serverA", serverChoices, err)
	}
	actionChoices, err := service.FilterChoices(ctx, scopedPrincipal, environmentID, ChoiceFilter{Dimension: ChoiceAction})
	if err != nil || len(actionChoices.Items) != 1 || actionChoices.Items[0].Value != "rrset.replace" {
		t.Fatalf("selected-zone action choices = %+v, %v; want only rrset.replace", actionChoices, err)
	}
	actorChoices, err := service.FilterChoices(ctx, scopedPrincipal, environmentID, ChoiceFilter{Dimension: ChoiceActor})
	if err != nil || len(actorChoices.Items) != 1 || actorChoices.Items[0].Label != "Allowed snapshot" {
		t.Fatalf("selected-zone actor choice = %+v, %v; want label from authorized zone snapshot only", actorChoices, err)
	}

	// An owner’s token cannot exceed its own scope, even after its grants change.
	ownerPrincipal := authz.User(ownerID)
	if err := authorization.ChangeEnvironmentGrant(ctx, ownerPrincipal, "", authz.RelationOwner, environmentID, nil, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = authorization.ChangeEnvironmentGrant(context.Background(), ownerPrincipal, authz.RelationOwner, "", environmentID, nil, nil)
	})
	tokenID := uuid.New()
	serverToken := ownerPrincipal
	serverToken.CredentialID = tokenID
	if err := pool.CreateAPIToken(ctx, db.APITokenRecord{
		ID: tokenID, UserID: ownerID, Name: "scoped", Status: db.APITokenActive, CreatedAt: now,
		Grants: []db.CredentialGrant{{EnvironmentID: uuid.New(), Role: string(authz.RelationViewer)}},
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.DeleteAPIToken(context.Background(), tokenID) })

	if _, err := service.FilterChoices(ctx, serverToken, environmentID, ChoiceFilter{Dimension: ChoiceServer}); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("token for another environment read choices: %v", err)
	}
	if _, err := service.List(ctx, serverToken, environmentID, Filter{}); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("token for another environment read events: %v", err)
	}
	grants := []db.CredentialGrant{{EnvironmentID: environmentID, ServerID: &serverA, Role: string(authz.RelationViewer)}}
	if _, err := pool.ReplaceAPITokenGrants(ctx, tokenID, grants); err != nil {
		t.Fatal(err)
	}
	if _, err := service.SystemFilterChoices(ctx, serverToken, ChoiceFilter{Dimension: ChoiceServer}); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("scoped token read global choices: %v", err)
	}
	choices, err := service.FilterChoices(ctx, serverToken, environmentID, ChoiceFilter{Dimension: ChoiceServer})
	if err != nil || len(choices.Items) != 1 || choices.Items[0].Value != serverA.String() {
		t.Fatalf("server-scoped token choices = %+v, %v", choices.Items, err)
	}
	serverEvents, err := service.List(ctx, serverToken, environmentID, Filter{Limit: 20})
	if err != nil || len(serverEvents.Items) != 3 {
		t.Fatalf("server-scoped token events = %+v, %v; want 3 serverA events", serverEvents.Items, err)
	}
	if err := pool.DeleteServer(ctx, environmentID, serverA); err != nil {
		t.Fatal(err)
	}
	if _, err := service.List(ctx, serverToken, environmentID, Filter{Limit: 20}); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("detached server token list = %v, want forbidden", err)
	}
}
