package server

import (
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

func TestZoneInventoryReadsOnePageAndReauthorizesContinuation(t *testing.T) {
	const opaqueCursor = "upstream+/cursor=="
	for _, inheritedRole := range []authz.Relation{authz.RelationViewer, ""} {
		t.Run(string(inheritedRole)+" scope", func(t *testing.T) {
			environmentID, actor := uuid.New(), authz.User(uuid.New())
			relationships := &serverTestScopedRelationships{}
			client := &serverTestZoneClient{
				zones: []connector.Zone{
					{ID: "a.example.", Name: "a.example.", DNSSEC: new(true)},
					{ID: "z.example.", Name: "z.example.", DNSSECUnavailable: true},
				},
			}
			store := &serverTestStore{records: make(map[uuid.UUID]db.ServerRecord)}
			service := newServerTestService(t, store, serverTestAuthorizer{}, relationships, testProviderForClient(client))
			server, err := service.Create(t.Context(), actor, environmentID, fixtureCreate("primary", "https://dns.test", "localhost", "secret"))
			if err != nil {
				t.Fatal(err)
			}
			firstGrant := authz.Item(environmentID, authz.ResourceTarget{Parent: db.ServerParent(server.ID), ItemID: client.zones[0].ID})
			secondGrant := authz.Item(environmentID, authz.ResourceTarget{Parent: db.ServerParent(server.ID), ItemID: client.zones[1].ID})
			relationships.roles = map[authz.Resource]authz.Relation{authz.Environment(environmentID): inheritedRole}
			relationships.grants = map[authz.Resource]authz.Relation{
				firstGrant: authz.RelationAdmin, secondGrant: authz.RelationOperator,
				authz.Item(environmentID, authz.ResourceTarget{Parent: db.ServerParent(uuid.New()), ItemID: "hidden.example."}): authz.RelationAdmin,
			}

			if inheritedRole != "" {
				client.nextCursor = opaqueCursor
				client.zones = client.zones[:1]
			}
			service.observations = testObservations(func(row db.ServerRecord, zones []Zone) {
				if row.ID == server.ID && zones[0].ID == firstGrant.ItemID {
					zones[0].ObservedCounts = &ObservedZoneCounts{ZoneCounts: ZoneCounts{RecordsByType: map[string]int64{"A": 3}}}
				}
			})
			page, err := service.ListZones(t.Context(), actor, environmentID, server.ID, connector.PageInput{Limit: 1})
			if err != nil || len(page.Items) != 1 || page.Items[0].ID != firstGrant.ItemID || page.Items[0].Role != authz.RelationAdmin ||
				page.Items[0].DNSSEC == nil || !*page.Items[0].DNSSEC || page.NextCursor == "" {
				t.Fatalf("first page = %+v, %v", page, err)
			}
			if inheritedRole != "" {
				client.zones = append(client.zones[:0], connector.Zone{ID: secondGrant.ItemID, DNSSECUnavailable: true})
				client.nextCursor = ""
			}
			second, err := service.ListZones(t.Context(), actor, environmentID, server.ID, connector.PageInput{Limit: 1, Cursor: page.NextCursor})
			if err != nil || len(second.Items) != 1 || second.Items[0].ID != secondGrant.ItemID || !second.Items[0].DNSSECUnavailable ||
				second.Items[0].Role != authz.RelationOperator || second.NextCursor != "" {
				t.Fatalf("second page = %+v, %v", second, err)
			}
			if counts := page.Items[0].ObservedCounts; counts == nil || counts.RecordCount() != 3 || second.Items[0].ObservedCounts != nil {
				t.Fatal("zone observations did not reflect the report at delivery")
			}
			if inheritedRole == "" {
				if client.zoneReads != 0 || client.metadataReads != 2 {
					t.Fatalf("grant reads = %d inventory, %d metadata", client.zoneReads, client.metadataReads)
				}
				relationships.roles[authz.Environment(environmentID)] = authz.RelationViewer
			} else {
				want := []connector.PageInput{{Limit: 1}, {Limit: 1, Cursor: opaqueCursor}}
				if !slices.Equal(client.pageInputs, want) || client.metadataReads != 0 {
					t.Fatalf("server reads = %+v, %d metadata", client.pageInputs, client.metadataReads)
				}
				current := store.records[server.ID]
				current.StorageConfirmed, current.LastTestStatus = true, new("passed")
				current.Members = []db.ServerEndpoint{current.Endpoint()}
				store.records[server.ID] = current
				service.observations = testObservations(func(db.ServerRecord, []Zone) { t.Error("accepted evidence from a withdrawn route") })
				before := client.zoneReads
				service.locker = serverTestLocker{beforeRead: func() {
					if client.zoneReads > before {
						current.Members = slices.Clone(current.Members)
						current.Members[0].RouteRevision++
						store.records[server.ID] = current
					}
				}}
				if _, err := service.ListZones(t.Context(), actor, environmentID, server.ID, connector.PageInput{}); !errors.Is(err, ErrServerChanged) {
					t.Errorf("page from excluded and re-admitted endpoint returned: %v", err)
				}
				service.locker = serverTestLocker{}
				service.observations = testObservations(func(db.ServerRecord, []Zone) {
					delete(relationships.roles, authz.Environment(environmentID))
				})
				if page, err := service.ListZones(t.Context(), actor, environmentID, server.ID, connector.PageInput{}); !errors.Is(err, authz.ErrNotFound) || len(page.Items) != 0 {
					t.Errorf("page delivered after scope narrowed: %v", err)
				}
			}
			if _, err := service.ListZones(t.Context(), actor, environmentID, server.ID, connector.PageInput{Limit: 1, Cursor: page.NextCursor}); !errors.Is(err, ErrServerChanged) {
				t.Fatalf("continuation with different scope = %v, want restart", err)
			}
		})
	}
}
