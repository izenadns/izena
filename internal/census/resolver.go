package census

import (
	"bytes"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/server"
)

func (z *Zone) key() ZoneTarget {
	return ZoneTarget{ServerID: z.ServerID, ZoneID: z.ZoneID}
}

type inventory struct {
	environment     uuid.UUID
	provider, store string
}

type objectKey struct {
	*inventory
	object string
}

type sourceKey struct {
	*inventory
	apex, class, view string
}

type zoneObject struct {
	representative   *Zone
	full, conflict   bool
	serial           *int64
	serialConflict   bool
	signed, unsigned bool
	sources          []*zoneObject
	visited          bool
	origin           *zoneObject
}

// Mark before descending. A back edge sees an unresolved origin. Shared
// upstreams are visited once even when many transfer paths converge.
func (o *zoneObject) resolve() *zoneObject {
	if o.visited || o.conflict {
		return o.origin
	}
	o.visited = true
	if t := o.representative.identity.Transfer; t == nil || t.Role != connector.RoleSecondary {
		o.origin = o
		return o
	}
	var origin *zoneObject
	for _, supplier := range o.sources {
		next := supplier.resolve()
		if next == nil || origin != nil && origin != next {
			return nil
		}
		origin = next
	}
	o.origin = origin
	return origin
}

// Keep each authorized copy attached to the object it contributed to.
// A nil origin leaves the copy inspectable but excludes it from logical totals.
type resolvedZone struct {
	*Zone
	object *zoneObject
}

func (z resolvedZone) primary() *Zone {
	if z.object.origin == nil {
		return nil
	}
	return z.object.origin.representative
}

// Contradictions affect the projected copy, never the shared report.
func (z resolvedZone) observation(disputedSigning string) Zone {
	value := *z.Zone
	if z.object.serialConflict {
		value.Counts = nil
	}
	if z.object.signed && z.object.unsigned {
		value.DNSSEC = disputedSigning
	}
	return value
}

type resolvedServer struct {
	Server
	store          *inventory
	zones, records int64
}

type resolution struct {
	servers    map[uuid.UUID]*resolvedServer
	zones      []resolvedZone
	incomplete bool
}

func resolve(view Snapshot, env uuid.UUID, scope db.EnvironmentTargets) resolution {
	result := resolution{servers: make(map[uuid.UUID]*resolvedServer, len(view.Servers)), zones: make([]resolvedZone, 0, len(view.Zones))}
	shared := make(map[inventory]*inventory)
	incomplete := make(map[*inventory]bool)
	for i := range view.Servers {
		s := &view.Servers[i]
		if _, visible := scope[db.ServerParent(s.ID)]; (env != uuid.Nil && s.EnvironmentID != env) || (scope != nil && !visible) {
			continue
		}
		registered := &resolvedServer{Server: *s}
		result.servers[s.ID] = registered
		if !scope.WholeParent(db.ServerParent(s.ID)) {
			// The catalog's age and coverage include other people's zones.
			registered.ObservedAt = time.Time{}
			registered.RefreshFailed, registered.RefreshPending = false, false
			registered.Incomplete, registered.catalogGap = false, false
		}
		if s.storage == "" || s.Provider == "" {
			continue
		}
		key := inventory{s.EnvironmentID, s.Provider, s.storage}
		if shared[key] == nil {
			shared[key] = &key
		}
		if !s.ZonesRead {
			// A missing alias may have supplied a rival in this view.
			// Its expiry cannot establish uniqueness on another alias.
			incomplete[shared[key]] = true
			continue
		}
		registered.store = shared[key]
	}
	type listener struct {
		env     uuid.UUID
		address string
	}
	listeners := make(map[listener]*inventory)
	for _, l := range view.listeners {
		if s := result.servers[l.ServerID]; s != nil && s.EnvironmentID == l.EnvironmentID {
			listeners[listener{l.EnvironmentID, l.Address}] = s.store
		}
	}
	objects := make(map[objectKey]*zoneObject, len(view.Zones))
	// A present nil entry means disputed or ambiguous. A withdrawn rival
	// must not make the remaining same-name zone unique by subtraction.
	candidates := make(map[sourceKey]*zoneObject, len(view.Zones))
	for i := range view.Zones {
		z := &view.Zones[i]
		s := result.servers[z.ServerID]
		if s == nil || s.store == nil || s.EnvironmentID != z.EnvironmentID || !scope.Allows(db.ServerParent(z.ServerID), z.ZoneID) || z.identity.Object == "" {
			continue
		}
		store := s.store
		key := objectKey{store, z.identity.Object}
		obj := objects[key]
		if obj == nil {
			obj = &zoneObject{representative: z}
			objects[key] = obj
		} else {
			obj.conflict = obj.conflict || !z.identity.Equal(obj.representative.identity)
			if bytes.Compare(z.ServerID[:], obj.representative.ServerID[:]) < 0 {
				obj.representative = z
			}
		}
		// A stale alias cannot supply totals merely because its ID sorts
		// first. Serial changes affect counts, not zone membership.
		obj.serialConflict = obj.serialConflict || server.SerialChanged(obj.serial, z.serial)
		obj.signed = obj.signed || z.DNSSEC == DNSSECSigned
		obj.unsigned = obj.unsigned || z.DNSSEC == DNSSECUnsigned
		if z.serial != nil {
			obj.serial = z.serial
		}
		if !z.withdrawn {
			result.zones = append(result.zones, resolvedZone{z, obj})
		}
		obj.full = obj.full || scope.WholeParent(db.ServerParent(z.ServerID))
		obj.conflict = obj.conflict || z.withdrawn
		t := z.identity.Transfer
		if t == nil || t.View == "" || t.Class == "" || z.identity.Apex == "" {
			continue
		}
		match := sourceKey{store, z.identity.Apex, t.Class, t.View}
		if previous, exists := candidates[match]; z.disputed || z.withdrawn || exists && previous != obj {
			candidates[match] = nil
		} else {
			candidates[match] = obj
		}
	}
	for key, obj := range objects {
		z := obj.representative
		t := z.identity.Transfer
		if t == nil || t.Role != connector.RoleSecondary {
			continue
		}
		seen := map[*zoneObject]bool{}
		for _, address := range t.Sources {
			store := listeners[listener{key.environment, address}]
			supplier := candidates[sourceKey{store, z.identity.Apex, t.Class, t.View}]
			if supplier == nil || supplier.conflict || (!supplier.full || incomplete[store]) && !supplier.representative.identity.Transfer.Unique {
				obj.conflict = true
				break
			}
			if !seen[supplier] {
				obj.sources = append(obj.sources, supplier)
				seen[supplier] = true
			}
		}
	}
	for _, obj := range objects {
		if obj.resolve() == nil {
			result.incomplete = true
			obj.sources = nil // Never present a partially proven supplier.
		}
	}
	// A later alias can invalidate an earlier observation. Count only
	// visible copies and decide catalog and sample coverage separately.
	for _, z := range result.zones {
		s := result.servers[z.ServerID]
		s.zones++
		s.Incomplete = s.Incomplete || z.Counts == nil || z.object.serialConflict
	}
	for id, s := range result.servers {
		if selected := scope[db.ServerParent(id)]; selected != nil {
			s.ZonesRead = s.ZonesRead && s.zones == int64(len(selected))
		}
		s.Incomplete = s.Incomplete || !s.ZonesRead || s.catalogGap
		result.incomplete = result.incomplete || !s.ZonesRead || s.catalogGap
	}
	return result
}

func (s *Snapshot) logicalMetrics() {
	resolved := resolve(*s, uuid.Nil, nil)
	s.LogicalIncomplete = resolved.incomplete
	for i, item := range s.Servers {
		s.Servers[i].Incomplete = resolved.servers[item.ID].Incomplete
	}
	zones := s.Zones[:0]
	for _, z := range resolved.zones {
		if z.primary() == z.Zone {
			zones = append(zones, z.observation(DNSSECUnknown))
		}
	}
	clear(s.Zones[len(zones):])
	s.Zones = zones
}
