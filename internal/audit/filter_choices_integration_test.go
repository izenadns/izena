//go:build integration

package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dbtest"
)

func TestAuditFilterChoicesHistoryAndContext(t *testing.T) {
	pool := dbtest.OpenWithParents(t, db.TestDatabaseURL(t), 4)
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
	parentA := testParent()
	parentB := db.ParentRef{Kind: "alternate", ID: parentA.ID}
	for _, ref := range []db.ParentRef{parentA, parentB} {
		if err := pool.RegisterTestParent(ctx, ref, environmentID, ref.Kind); err != nil {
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
	itemOne, itemTwo := "one.example.", "two.example."
	actorName, detachedParentName, liveParentName := strings.Repeat("界", 200), strings.Repeat("🟢", 200), strings.Repeat("測", 200)
	seed(db.AuditEventRecord{EnvironmentID: &environmentID, ActorKind: "user", ActorID: &actorID, Parent: &parentA, Action: "item.update", ResourceType: "item", Status: "succeeded", ItemID: &itemOne, CreatedAt: now.Add(-2 * time.Hour)}, map[string]string{"resource_name": needle, "actor_name": "Early actor", "actor_email": "old@example.test", "parent_id": parentA.ID.String(), "parent_name": "Old parent"})
	seed(db.AuditEventRecord{EnvironmentID: &environmentID, ActorKind: "user", ActorID: &actorID, Parent: &parentB, Action: "child.create", Status: "failed", ResourceType: "child", ItemID: &itemTwo, CreatedAt: now.Add(-time.Hour)}, map[string]string{"actor_name": actorName, "actor_email": "new@example.test", "parent_id": parentB.ID.String(), "parent_name": "Alternate"})
	// The same UUID in another actor namespace must remain a different choice.
	seed(db.AuditEventRecord{EnvironmentID: &environmentID, ActorKind: "service_account", ActorID: &actorID, Parent: &parentA, Action: "item.update", ResourceType: "item", Status: "failed", ItemID: &itemOne, CreatedAt: now.Add(-90 * time.Minute)}, map[string]string{"resource_name": needle, "actor_name": "Historical automation", "parent_id": parentA.ID.String(), "parent_name": detachedParentName})
	seed(db.AuditEventRecord{EnvironmentID: &environmentID, ActorKind: "system", Parent: &parentB, Action: "parent.test", Status: "succeeded", ResourceType: "parent", CreatedAt: now.Add(-30 * time.Minute)}, map[string]string{"resource_name": needle, "parent_id": parentB.ID.String(), "parent_name": liveParentName})
	seed(db.AuditEventRecord{EnvironmentID: &otherEnvironmentID, ActorKind: "user", ActorID: &actorID, Action: "item.update", ResourceType: "item", Status: "succeeded", CreatedAt: now}, map[string]string{"actor_name": "Another environment label", "resource_name": needle})
	if err := pool.DeleteUser(ctx, actorID); err != nil {
		t.Fatal(err)
	}
	if err := pool.DetachTestParent(ctx, parentA); err != nil {
		t.Fatal(err)
	}
	admin := authz.User(uuid.New())
	from, to := now.Add(-3*time.Hour), now.Add(time.Minute)
	base := Filter{ActorID: &actorID, ActorKind: "user", Parent: &parentA, Action: "item.update", Status: "succeeded", ItemID: itemOne, ResourceType: "item", Query: needle, CreatedAfter: &from, CreatedBefore: &to}
	check := func(dimension ChoiceDimension, filter Filter, want []string) FilterChoicePage {
		t.Helper()
		page, err := service.FilterChoices(ctx, admin, environmentID, ChoiceFilter{Dimension: dimension, Filter: filter})
		if err != nil {
			t.Fatal(err)
		}
		values := func(p FilterChoicePage) []string {
			result := make([]string, len(p.Items))
			for n, item := range p.Items {
				result[n] = item.Value
			}
			return result
		}
		if !slices.Equal(values(page), want) {
			t.Fatalf("dimension=%s got=%+v want=%v", dimension, page.Items, want)
		}
		if filter.Parent != nil && dimension != ChoiceParent {
			global, err := service.SystemFilterChoices(ctx, admin, ChoiceFilter{Dimension: dimension, Filter: filter})
			if err != nil || !slices.Equal(values(global), want) {
				t.Fatalf("system dimension=%s got=%+v want=%v err=%v", dimension, global.Items, want, err)
			}
		}
		return page
	}
	for _, test := range []struct{ kind, status, label, originalName, originalEmail, parentName string }{
		{"user", "succeeded", actorName + " (new@example.test)", "Early actor", "old@example.test", "Old parent"},
		{"service_account", "failed", "Historical automation", "Historical automation", "", detachedParentName},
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
		if event.EnvironmentID == nil || *event.EnvironmentID != environmentID || event.Parent == nil || *event.Parent != parentA || event.Details["parent_name"] != test.parentName {
			t.Fatalf("actor kind=%q lost its historical parent scope: %#v", test.kind, event)
		}
	}
	actionFilter := base
	actionFilter.Action = "child.create"
	check(ChoiceAction, actionFilter, []string{"item.update"})
	parentFilter := base
	parentFilter.Parent = &parentB
	parentPage := check(ChoiceParent, parentFilter, []string{parentA.Kind + ":" + parentA.ID.String()})
	if parentPage.Items[0].Label != detachedParentName {
		t.Fatalf("detached parent lost its latest historical label: %+v", parentPage)
	}
	liveParentPage := check(ChoiceParent, Filter{ActorKind: "system", Action: "parent.test", Query: needle}, []string{parentB.Kind + ":" + parentB.ID.String()})
	if liveParentPage.Items[0].Label != liveParentName {
		t.Fatalf("live parent lost its latest historical label: %+v", liveParentPage)
	}
	statusFilter := base
	statusFilter.Status = "failed"
	check(ChoiceStatus, statusFilter, []string{"succeeded"})
	for _, exclude := range []Filter{
		{Query: "absent-" + needle}, {Query: needle, ItemID: "absent.example."},
		{Query: needle, ResourceType: "absent"}, {Query: needle, CreatedAfter: &to},
	} {
		check(ChoiceActor, exclude, nil)
	}
	check(ChoiceActor, Filter{ActorKind: "system", Action: "parent.test", Query: needle}, []string{"system"})
	createdParent := testParent()
	creationName := "Created parent " + uuid.NewString()
	handle, err := service.Writer().Start(ctx, Input{
		EnvironmentID: &environmentID, Actor: authz.Principal{Kind: authz.PrincipalSystem},
		Action: ActionEnvironmentGrantCreate, ResourceType: "parent", RequestID: uuid.NewString(),
	})
	if err != nil {
		t.Fatal(err)
	}
	started, err := service.List(ctx, admin, environmentID, Filter{Action: string(ActionEnvironmentGrantCreate)})
	if err != nil || len(started.Items) != 1 || started.Items[0].Parent != nil || started.Items[0].Details["parent_id"] != "" {
		t.Fatalf("creation before its result = %+v, err=%v; want no parent identity yet", started, err)
	}
	failedHandle, err := service.Writer().Start(ctx, Input{
		EnvironmentID: &environmentID, Actor: authz.Principal{Kind: authz.PrincipalSystem},
		Action: ActionEnvironmentGrantCreate, ResourceType: "parent", RequestID: uuid.NewString(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Writer().Finalize(ctx, failedHandle, StatusFailed, "operation_failed", Completion{}); err != nil {
		t.Fatal(err)
	}
	failed, err := service.List(ctx, admin, environmentID, Filter{Action: string(ActionEnvironmentGrantCreate), Status: string(StatusFailed)})
	if err != nil || len(failed.Items) != 1 || failed.Items[0].Parent != nil || failed.Items[0].Details["parent_id"] != "" {
		t.Fatalf("failed creation = %+v, err=%v; want no unknown parent identity", failed, err)
	}
	if err := pool.RegisterTestParent(ctx, createdParent, environmentID, creationName); err != nil {
		t.Fatal(err)
	}
	if err := service.Writer().Finalize(ctx, handle, StatusSucceeded, "", Completion{
		Parent: &createdParent, Details: map[string]string{"parent_id": createdParent.ID.String(), "parent_name": creationName},
	}); err != nil {
		t.Fatal(err)
	}
	if err := pool.DetachTestParent(ctx, createdParent); err != nil {
		t.Fatal(err)
	}
	resourceID, unrelatedActorID := createdParent.ID.String(), uuid.New()
	seed(db.AuditEventRecord{EnvironmentID: &environmentID, ActorKind: "user", ActorID: &unrelatedActorID, Action: string(ActionUserUpdate), ResourceType: "user", ResourceID: &resourceID, Status: "failed", CreatedAt: now}, map[string]string{"resource_name": creationName})
	created, err := service.List(ctx, admin, environmentID, Filter{Parent: &createdParent})
	if err != nil || len(created.Items) != 1 || created.Items[0].ID != handle.ID {
		t.Fatalf("created-parent filter = %+v, err=%v; want only its creation, not a same-id user resource", created, err)
	}
	if created.Items[0].Parent == nil || *created.Items[0].Parent != createdParent || created.Items[0].Details["parent_id"] != createdParent.ID.String() || created.Items[0].Details["parent_name"] != creationName {
		t.Fatalf("creation lost its finalized identity after deletion: %#v", created.Items[0])
	}
	createdChoice := check(ChoiceParent, Filter{Action: string(ActionEnvironmentGrantCreate)}, []string{createdParent.Kind + ":" + createdParent.ID.String()})
	if createdChoice.Items[0].Label != creationName {
		t.Fatalf("created-parent choice = %+v; want its finalized name", createdChoice)
	}
	check(ChoiceAction, Filter{Parent: &createdParent}, []string{string(ActionEnvironmentGrantCreate)})
	check(ChoiceActor, Filter{Parent: &createdParent}, []string{"system"})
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
	databaseURL := db.TestDatabaseURL(t)
	pool := dbtest.OpenWithParents(t, databaseURL, 4)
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

	parentA := testParent()
	parentB := db.ParentRef{Kind: "alternate", ID: parentA.ID}
	for _, ref := range []db.ParentRef{parentA, parentB} {
		if err := pool.RegisterTestParent(ctx, ref, environmentID, ref.Kind); err != nil {
			t.Fatal(err)
		}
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

	allowedItem, hiddenItem, otherParentItem := "allowed.example.", "hidden.example.", "allowed.example."
	seed := func(parent *db.ParentRef, itemID *string, action string, resourceType string, offset time.Duration, details map[string]string) {
		t.Helper()
		encoded, _ := json.Marshal(details)
		createdAt := now.Add(offset)
		if _, err := pool.CreateAuditEvent(ctx, db.AuditEventRecord{
			ID: uuid.New(), EnvironmentID: &environmentID, Parent: parent, ItemID: itemID,
			ActorKind: "user", ActorID: &actorID, Action: action, ResourceType: resourceType,
			Status: "succeeded", RequestID: uuid.NewString(), Details: encoded,
			CreatedAt: createdAt, CompletedAt: &createdAt,
		}); err != nil {
			t.Fatal(err)
		}
	}
	seed(&parentA, &allowedItem, "item.update", "item", -4*time.Minute, map[string]string{"actor_name": "Allowed snapshot", "parent_name": "Parent A"})
	seed(&parentA, &hiddenItem, "child.update", "child", -3*time.Minute, map[string]string{"actor_name": "Hidden item snapshot", "parent_name": "Parent A"})
	seed(&parentA, nil, "parent.test", "parent", -2*time.Minute, map[string]string{"actor_name": "Parent snapshot", "parent_name": "Parent A"})
	seed(&parentB, &otherParentItem, "item.delete", "item", -time.Minute, map[string]string{"actor_name": "Other parent snapshot", "parent_name": "Alternate B"})
	seed(nil, nil, "access.grant.create", "grant", 0, map[string]string{"actor_name": "Environment snapshot"})

	scopedPrincipal := authz.User(scopedUserID)
	target := authz.ResourceTarget{Parent: parentA, ItemID: allowedItem}
	if err := authorization.ChangeEnvironmentGrant(ctx, scopedPrincipal, "", authz.RelationViewer, environmentID, nil, []authz.ResourceTarget{target}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = authorization.ChangeEnvironmentGrant(context.Background(), scopedPrincipal, authz.RelationViewer, "", environmentID, []authz.ResourceTarget{target}, nil)
	})

	events, err := service.List(ctx, scopedPrincipal, environmentID, Filter{Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(events.Items) != 1 || events.Items[0].Action != "item.update" || events.Items[0].ItemID != allowedItem {
		t.Fatalf("selected-item audit events = %+v, want only allowed.example. item.update", events.Items)
	}

	parentChoices, err := service.FilterChoices(ctx, scopedPrincipal, environmentID, ChoiceFilter{Dimension: ChoiceParent})
	if err != nil || len(parentChoices.Items) != 1 || parentChoices.Items[0].Value != parentA.Kind+":"+parentA.ID.String() {
		t.Fatalf("selected-item parent choices = %+v, %v; want only parentA", parentChoices, err)
	}
	actionChoices, err := service.FilterChoices(ctx, scopedPrincipal, environmentID, ChoiceFilter{Dimension: ChoiceAction})
	if err != nil || len(actionChoices.Items) != 1 || actionChoices.Items[0].Value != "item.update" {
		t.Fatalf("selected-item action choices = %+v, %v; want only item.update", actionChoices, err)
	}
	actorChoices, err := service.FilterChoices(ctx, scopedPrincipal, environmentID, ChoiceFilter{Dimension: ChoiceActor})
	if err != nil || len(actorChoices.Items) != 1 || actorChoices.Items[0].Label != "Allowed snapshot" {
		t.Fatalf("selected-item actor choice = %+v, %v; want label from authorized item snapshot only", actorChoices, err)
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
	parentToken := ownerPrincipal
	parentToken.CredentialID = tokenID
	if err := pool.CreateAPIToken(ctx, db.APITokenRecord{
		ID: tokenID, UserID: ownerID, Name: "scoped", Status: db.APITokenActive, CreatedAt: now,
		Grants: []db.CredentialGrant{{EnvironmentID: uuid.New(), Role: string(authz.RelationViewer)}},
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.DeleteAPIToken(context.Background(), tokenID) })

	assertHidden := func() {
		t.Helper()
		if _, err := service.FilterChoices(ctx, parentToken, environmentID, ChoiceFilter{Dimension: ChoiceActor}); !errors.Is(err, authz.ErrForbidden) {
			t.Fatalf("out-of-scope token read choices: %v", err)
		}
		if _, err := service.List(ctx, parentToken, environmentID, Filter{}); !errors.Is(err, authz.ErrForbidden) {
			t.Fatalf("out-of-scope token read events: %v", err)
		}
	}
	assertHidden()
	grant := db.CredentialGrant{EnvironmentID: environmentID, Role: string(authz.RelationViewer)}
	itemOnly := grant
	itemOnly.Parent = &db.ParentRef{Kind: "fixture", ID: uuid.New()}
	itemOnly.ItemID = new("selected")
	if _, err := pool.ReplaceAPITokenGrants(ctx, tokenID, []db.CredentialGrant{itemOnly}); err != nil {
		t.Fatal(err)
	}
	assertHidden()
	if _, err := pool.ReplaceAPITokenGrants(ctx, tokenID, []db.CredentialGrant{grant}); err != nil {
		t.Fatal(err)
	}
	environmentEvents, err := service.List(ctx, parentToken, environmentID, Filter{Limit: 20})
	if err != nil || len(environmentEvents.Items) != 5 || environmentEvents.Items[0].Action != "access.grant.create" {
		t.Fatalf("environment token events = %+v, %v", environmentEvents.Items, err)
	}
	environmentChoices, err := service.FilterChoices(ctx, parentToken, environmentID, ChoiceFilter{Dimension: ChoiceActor})
	if err != nil || len(environmentChoices.Items) != 1 || environmentChoices.Items[0].Value != "user:"+actorID.String() {
		t.Fatalf("environment token choices = %+v, %v", environmentChoices.Items, err)
	}
	grants := []db.CredentialGrant{{EnvironmentID: environmentID, Parent: &parentA, Role: string(authz.RelationViewer)}}
	if _, err := pool.ReplaceAPITokenGrants(ctx, tokenID, grants); err != nil {
		t.Fatal(err)
	}
	if _, err := service.SystemFilterChoices(ctx, parentToken, ChoiceFilter{Dimension: ChoiceParent}); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("scoped token read global choices: %v", err)
	}
	choices, err := service.FilterChoices(ctx, parentToken, environmentID, ChoiceFilter{Dimension: ChoiceParent})
	if err != nil || len(choices.Items) != 1 || choices.Items[0].Value != parentA.Kind+":"+parentA.ID.String() {
		t.Fatalf("parent-scoped token choices = %+v, %v", choices.Items, err)
	}
	parentEvents, err := service.List(ctx, parentToken, environmentID, Filter{Limit: 20})
	if err != nil || len(parentEvents.Items) != 3 {
		t.Fatalf("parent-scoped token events = %+v, %v; want 3 parentA events", parentEvents.Items, err)
	}
	if err := pool.DetachTestParent(ctx, parentA); err != nil {
		t.Fatal(err)
	}
	if _, err := service.List(ctx, parentToken, environmentID, Filter{Limit: 20}); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("detached parent token list = %v, want forbidden", err)
	}
}
