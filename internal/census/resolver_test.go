package census

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"

	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/server"
)

const sourceAddress = "192.0.2.1:5353"

func mixedDirectory() Snapshot {
	env := uuid.UUID{99}
	view := Snapshot{Environments: []Environment{{ID: env}}}
	for i, addr := range []string{sourceAddress, "192.0.2.2:53", "192.0.2.3:53", "192.0.2.4:53"} {
		id := uuid.UUID{byte(i + 1)}
		view.Servers = append(view.Servers, Server{ID: id, EnvironmentID: env, Provider: "fixture", storage: id.String(), ZonesRead: true})
		view.listeners = append(view.listeners, db.TransferListener{ServerID: id, EnvironmentID: env, Address: addr})
	}
	add := func(id byte, name string, from ...string) {
		role := connector.RolePrimary
		if len(from) > 0 {
			role = connector.RoleSecondary
		}
		t := &connector.Transfer{Role: role, Class: "IN", View: "default", Sources: from}
		view.Zones = append(view.Zones, Zone{ServerID: uuid.UUID{id}, EnvironmentID: env, ZoneID: name, ZoneName: name + ".", Kind: role, Provider: "fixture", identity: server.ZoneIdentity{Apex: name, Object: "digest/" + name, Kind: role, Transfer: t},
			Counts: &server.ObservedZoneCounts{ZoneCounts: server.ZoneCounts{RecordsByType: map[string]int64{"A": int64(id)}}},
		})
	}
	add(1, "red")
	add(2, "blue")
	add(3, "green")
	add(3, "red", sourceAddress)
	add(3, "blue", "192.0.2.2:53")
	add(1, "green", "192.0.2.3:53")
	add(4, "red", "192.0.2.3:53", sourceAddress)
	return view
}

func metricRecords(v Snapshot) int64 {
	var total int64
	for _, z := range v.Zones {
		if z.Counts != nil {
			total += z.Counts.RecordCount()
		}
	}
	return total
}

func TestDirectoryResolvesPerZoneAcrossRelaysAndAliases(t *testing.T) {
	v := mixedDirectory()
	env := v.Environments[0].ID
	alias := v.Servers[0]
	alias.ID = uuid.UUID{5}
	v.Servers = append(v.Servers, alias)
	z := v.Zones[0]
	z.ServerID = alias.ID
	v.Zones = append(v.Zones, z)
	page, err := directoryPage(v, env, nil, authz.User(uuid.New()), DirectoryQuery{})
	if err != nil || !page.Complete || len(page.Rows) != 3 || len(page.Rows[2].Copies) != 4 || page.Rows[2].Copies[0].ServerID != (uuid.UUID{1}) {
		t.Fatalf("grouped rows %+v err=%v", page, err)
	}
	if sources := page.Rows[2].Copies[2].Suppliers; len(sources) != 2 || sources[0] != (ZoneTarget{ServerID: uuid.UUID{3}, ZoneID: "red"}) {
		t.Fatalf("lost relay: %+v", sources)
	}
	query := DirectoryQuery{ServerID: uuid.UUID{3}, Kind: connector.RoleSecondary, Search: "red"}
	matched, err := directoryPage(v, env, nil, authz.User(uuid.New()), query)
	if err != nil || len(matched.Rows) != 1 || len(matched.Rows[0].Copies) != 4 || matched.Rows[0].Copies[0].ServerID != query.ServerID {
		t.Fatal("filter must select the matching copy while retaining the whole group", err)
	}
	summary := summarizeScopedEnvironment(v, env, nil)
	if !summary.Zones.Complete || len(summary.Records.ByType) != 1 || summary.Records.ByType[0].Count != 6 || len(summary.Servers) != 5 {
		t.Fatalf("logical totals %+v", summary)
	}
	v.logicalMetrics()
	if len(v.Zones) != 3 || metricRecords(v) != 6 || v.LogicalIncomplete {
		t.Fatal("metric origin differs from overview")
	}
}

func TestAliasSerialDisagreementWithholdsCountsOnly(t *testing.T) {
	v := mixedDirectory()
	env := v.Environments[0].ID
	alias := v.Servers[0]
	alias.ID = uuid.UUID{5}
	v.Servers = append(v.Servers, alias)
	v.Zones[0].serial = new(int64(1))
	v.Zones[0].Counts = &server.ObservedZoneCounts{ZoneCounts: server.ZoneCounts{RecordsByType: map[string]int64{"A": 1}}}
	z := v.Zones[0]
	z.ServerID, z.serial = alias.ID, new(int64(2))
	v.Zones = append(v.Zones, z)
	page, err := directoryPage(v, env, nil, authz.User(uuid.New()), DirectoryQuery{})
	if err != nil || !page.Complete || len(page.Rows) != 3 || page.Rows[2].Copies[0].Counts != nil {
		t.Fatal("alias disagreement changed membership or exposed disputed counts")
	}
	summary := summarizeScopedEnvironment(v, env, nil)
	if !summary.Zones.Complete || summary.Records.Complete || len(summary.Records.ByType) != 1 || summary.Records.ByType[0].Count != 5 {
		t.Fatal("a lower registration ID decided which serial to count")
	}
	v.logicalMetrics()
	if len(v.Zones) != 3 || metricRecords(v) != 5 || v.LogicalIncomplete || !v.Servers[0].Incomplete || !v.Servers[len(v.Servers)-1].Incomplete {
		t.Fatal("metrics retained disputed alias counts")
	}
}

func TestAliasSigningDisagreementIsUnknown(t *testing.T) {
	for _, aliasID := range []uuid.UUID{{0, 5}, {5}} {
		v := mixedDirectory()
		env := v.Environments[0].ID
		v.Zones[0].DNSSEC, v.Zones[3].DNSSEC = DNSSECSigned, DNSSECUnsigned
		alias, z := v.Servers[0], v.Zones[0]
		alias.ID, z.ServerID, z.DNSSEC = aliasID, aliasID, DNSSECUnsigned
		v.Servers = append(v.Servers, alias)
		v.Zones = append(v.Zones, z)
		scope := db.EnvironmentTargets{db.ServerParent(v.Servers[0].ID): nil, db.ServerParent(v.Servers[2].ID): nil}
		if got := summarizeScopedEnvironment(v, env, scope); got.Zones.DNSSEC.Signed != 1 {
			t.Fatal("a receiver or hidden alias disputed the visible primary")
		}
		if got := summarizeScopedEnvironment(v, env, nil); !got.Zones.Complete || got.Zones.DNSSEC.Unknown != 3 {
			t.Fatalf("alias order decided signing: %+v", got.Zones)
		}
		for _, tc := range []struct {
			visible db.EnvironmentTargets
			want    string
		}{{scope, DNSSECSigned}, {nil, server.DNSSECUnavailable}} {
			page, err := directoryPage(v, env, tc.visible, authz.User(uuid.New()), DirectoryQuery{Search: "red", Limit: 1})
			if err != nil || len(page.Rows) != 1 || page.Rows[0].Copies[0].DNSSEC != tc.want {
				t.Fatalf("directory signing, want %s: %+v, %v", tc.want, page, err)
			}
		}
		v.logicalMetrics()
		if len(v.Zones) != 3 || metricRecords(v) != 6 {
			t.Fatal("signing conflict changed membership or suppressed counts")
		}
		for _, zone := range v.Zones {
			if zone.ZoneID == "red" && zone.DNSSEC != DNSSECUnknown {
				t.Fatal("metrics published disputed signing")
			}
		}
	}
}

func TestDirectoryDoesNotInferMissingEdges(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Snapshot)
	}{
		{"cycle", func(v *Snapshot) { v.Zones[3].identity.Transfer.Sources = []string{"192.0.2.4:53"} }},
		{"wrong view", func(v *Snapshot) { v.Zones[0].identity.Transfer.View = "internal" }},
		{"unknown class", func(v *Snapshot) { v.Zones[0].identity.Transfer.Class = "" }},
		{"missing source", func(v *Snapshot) { v.Zones[3].identity.Transfer.Sources = nil }},
		{"partially known", func(v *Snapshot) { v.Zones[3].identity.Transfer.Sources = []string{sourceAddress, "192.0.2.9:53"} }},
		{"dispute", func(v *Snapshot) { v.Zones[0].disputed = true }},
		{"expired rival alias", func(v *Snapshot) {
			alias := v.Servers[0]
			alias.ID, alias.ZonesRead = uuid.UUID{5}, false
			v.Servers = append(v.Servers, alias)
		}},
		{"withdrawn rival", func(v *Snapshot) {
			z := v.Zones[0]
			z.identity.Object = "other"
			z.ZoneID = "other"
			z.withdrawn = true
			v.Zones = append(v.Zones, z)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := mixedDirectory()
			tc.change(&v)
			got := resolve(v, v.Environments[0].ID, nil)
			if got.zones[3].primary() != nil || got.zones[6].primary() != nil || got.zones[4].primary() != &v.Zones[1] {
				t.Fatal("unproven transfer resolved or unrelated supplier lost")
			}
			v.logicalMetrics()
			if !v.LogicalIncomplete || len(v.Zones) != 3 || metricRecords(v) != 6 {
				t.Fatal("unresolved receiver entered totals")
			}
		})
	}
}

func TestDirectoryDisputedAliasCannotSupplyTransfers(t *testing.T) {
	v := mixedDirectory()
	alias, expired := v.Servers[0], v.Servers[0]
	alias.ID, expired.ID, expired.ZonesRead = uuid.UUID{5}, uuid.UUID{6}, false
	v.Servers = append(v.Servers, alias, expired)
	old := v.Zones[0]
	old.ServerID = alias.ID
	v.Zones = append(v.Zones, old)
	v.Zones[0].identity.Transfer = nil
	v.Zones[0].Kind, v.Zones[0].identity.Kind = "native", "native"
	check := func() {
		t.Helper()
		page, err := directoryPage(v, v.Environments[0].ID, nil, authz.User(uuid.New()), DirectoryQuery{Search: "red"})
		if err != nil || page.Complete || len(page.Rows) != 4 {
			t.Fatalf("disputed copies were hidden or merged: %+v, %v", page, err)
		}
		for _, row := range page.Rows {
			if !row.Unresolved || len(row.Copies) != 1 || len(row.Copies[0].Suppliers) != 0 {
				t.Fatal("presented a disputed supplier or receiver as verified")
			}
		}
	}
	check()
	// Two kinds with no transfer metadata still contradict one another.
	v.Zones[len(v.Zones)-1].identity.Transfer = nil
	check()
}

func TestDirectoryCursorTracksVisibleMembership(t *testing.T) {
	v := mixedDirectory()
	env := v.Environments[0].ID
	actor := authz.User(uuid.New())
	q := DirectoryQuery{Limit: 1}
	first, err := directoryPage(v, env, nil, actor, q)
	if err != nil || first.Next == "" || first.Rows[0].Copies[0].ZoneID != "blue" {
		t.Fatal("first page", err)
	}
	q.Cursor = first.Next
	v.Zones[1].Counts = &server.ObservedZoneCounts{ObservedAt: time.Now(), ZoneCounts: server.ZoneCounts{RecordsByType: map[string]int64{"A": 1}}}
	second, err := directoryPage(v, env, nil, actor, q)
	if err != nil || second.Rows[0].Copies[0].ZoneID != "green" {
		t.Fatal("count invalidated cursor", err)
	}
	if _, err = directoryPage(v, env, nil, authz.User(uuid.New()), q); !errors.Is(err, ErrDirectoryChanged) {
		t.Fatal("cursor reusable by another principal")
	}
	// Moving both copies to a different view changes the visible link
	// without changing the order, group membership or any zone ID.
	v.Zones[1].identity.Transfer.View, v.Zones[4].identity.Transfer.View = "private", "private"
	if _, err = directoryPage(v, env, nil, actor, q); !errors.Is(err, ErrDirectoryChanged) {
		t.Fatal("cursor survived a change of DNS view")
	}
	v = mixedDirectory()
	v.listeners = nil
	if _, err = directoryPage(v, env, nil, actor, q); !errors.Is(err, ErrDirectoryChanged) {
		t.Fatal("cursor survived regrouping")
	}
}

func TestDirectoryCursorBindsSelectedItems(t *testing.T) {
	view := mixedDirectory()
	env, actor := view.Environments[0].ID, authz.User(uuid.New())
	first, second := db.ServerParent(uuid.UUID{1}), db.ServerParent(uuid.UUID{2})
	scope := db.EnvironmentTargets{first: {"red": true, "green": true}, second: {"blue": true}}
	query := DirectoryQuery{Limit: 1}
	page, err := directoryPage(view, env, scope, actor, query)
	if err != nil || page.Next == "" {
		t.Fatalf("first page: %v, %v", page, err)
	}
	query.Cursor = page.Next
	same := db.EnvironmentTargets{second: {"blue": true}, first: {"green": true, "red": true}}
	if _, err := directoryPage(view, env, same, actor, query); err != nil {
		t.Fatalf("same selection in a different order: %v", err)
	}
	// The rows are unchanged. A now wider grant must still invalidate the cursor.
	same[first]["absent"] = true
	if _, err := directoryPage(view, env, same, actor, query); !errors.Is(err, ErrDirectoryChanged) {
		t.Fatalf("cursor survived a change of selection: %v", err)
	}
}

func TestHiddenRivalDoesNotAffectDirectory(t *testing.T) {
	v := mixedDirectory()
	env := v.Environments[0].ID
	actor := authz.User(uuid.New())
	a := uuid.UUID{1}
	scope := db.EnvironmentTargets{db.ServerParent(a): {"red": true}, db.ServerParent(uuid.UUID{3}): nil}
	q := DirectoryQuery{Search: "ReD", ServerID: uuid.UUID{3}}
	for _, unique := range []bool{false, true} {
		v.Zones[0].identity.Transfer.Unique = unique
		before, err := directoryPage(v, env, scope, actor, q)
		if err != nil || len(before.Rows) != 1 || before.Rows[0].Unresolved == unique {
			t.Fatalf("restricted proof %v %+v", err, before)
		}
		rival := v.Zones[0]
		rival.ZoneID = "hidden"
		rival.identity.Object = "hidden"
		v.Zones = append(v.Zones, rival)
		after, err := directoryPage(v, env, scope, actor, q)
		if err != nil || !reflect.DeepEqual(before, after) {
			t.Fatal("hidden rival changed visible results")
		}
		v.Zones = v.Zones[:len(v.Zones)-1]
	}
}

func TestDirectoryPagesCopiesWithoutRepeatingSummary(t *testing.T) {
	v := mixedDirectory()
	for i := byte(5); i <= 40; i++ {
		s := v.Servers[1]
		s.ID = uuid.UUID{i}
		z := v.Zones[1]
		z.ServerID = s.ID
		v.Servers = append(v.Servers, s)
		v.Zones = append(v.Zones, z)
	}
	env, actor := v.Environments[0].ID, authz.User(uuid.New())
	q := DirectoryQuery{Limit: 2}
	page, err := directoryPage(v, env, nil, actor, q)
	if err != nil || len(page.Rows) != 1 || len(page.Rows[0].Copies) != 32 || page.Next == "" || !page.Rows[0].MoreCopies {
		t.Fatal("missing copies cursor", err)
	}
	q.Cursor = page.Next
	tail, err := directoryPage(v, env, nil, actor, q)
	if err != nil || len(tail.Rows) != 2 || len(tail.Rows[0].Copies) != 6 || tail.Rows[0].MoreCopies || tail.Rows[1].Copies[0].ZoneID != "green" || tail.Next == "" {
		t.Fatal("incorrect remaining copies", err)
	}
	q.Cursor = tail.Next
	last, err := directoryPage(v, env, nil, actor, q)
	if err != nil || len(last.Rows) != 1 || last.Rows[0].Copies[0].ZoneID != "red" || last.Next != "" {
		t.Fatal("lost the ordinary groups after a partial group", err)
	}
	seen := map[uuid.UUID]bool{}
	for _, row := range []DirectoryRow{page.Rows[0], tail.Rows[0]} {
		for _, copy := range row.Copies {
			if seen[copy.ServerID] {
				t.Fatal("repeated copy")
			}
			seen[copy.ServerID] = true
		}
	}
}
