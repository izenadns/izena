package census

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/server"
)

var ErrDirectoryChanged = errors.New("zone directory changed")

type DirectoryQuery struct {
	ServerID             uuid.UUID
	Search, Kind, Cursor string
	Limit                int
}
type Directory struct {
	Rows                                    []DirectoryRow
	Kinds                                   []string
	Revision, Next                          string
	Complete, RefreshPending, RefreshFailed bool
	ExpiresAt                               *time.Time
}
type DirectoryRow struct {
	Copies                 []Copy
	Unresolved, MoreCopies bool
}
type ZoneTarget struct {
	ServerID uuid.UUID
	ZoneID   string
}

type Copy struct {
	ZoneTarget
	Name, Kind, TransferRole, View, DNSSEC string
	Serial                                 *int64
	Counts                                 *server.ObservedZoneCounts `json:"-"`
	Suppliers                              []ZoneTarget
}

// Both the response and its cursor use the same visible relationships.
// Add volatile observations only to the copies on the requested page.
func (z resolvedZone) link() Copy {
	c := Copy{ZoneTarget: z.key(), Name: z.ZoneName, Kind: z.Kind}
	if t := z.identity.Transfer; t != nil {
		c.TransferRole, c.View = t.Role, t.View
	}
	for _, source := range z.object.sources {
		c.Suppliers = append(c.Suppliers, source.representative.key())
	}
	return c
}

func (s *DirectoryService) Directory(ctx context.Context, actor authz.Principal, env uuid.UUID, q DirectoryQuery) (Directory, error) {
	return authorizedView(ctx, s.Service, actor, env, 0, func(view Snapshot, scope db.EnvironmentTargets) (Directory, error) {
		return directoryPage(view, env, scope, actor, q)
	})
}

func (s *DirectoryService) RefreshDirectory(ctx context.Context, actor authz.Principal, env uuid.UUID) error {
	return s.locker.Lock(ctx, func(ctx context.Context) error {
		// Refresh needs only whole-registration grants, never report contents.
		scope, _, err := s.environmentScope(authz.FreshRead(ctx), actor, env)
		if err != nil {
			return err
		}
		if _, err := s.directory.EnvironmentByID(ctx, env); errors.Is(err, db.ErrEnvironmentNotFound) {
			return authz.ErrNotFound
		} else if err != nil {
			return errors.Join(ErrUnavailable, err)
		}
		var ids []uuid.UUID
		if scope != nil {
			for _, id := range scope.ServerIDs() {
				if scope.WholeParent(db.ServerParent(id)) {
					ids = append(ids, id)
				}
			}
			if len(ids) == 0 {
				return authz.ErrForbidden
			}
		}
		if err = s.directory.RequestZoneRefresh(ctx, env, ids); err != nil {
			return errors.Join(ErrUnavailable, err)
		}
		return nil
	})
}

func (q DirectoryQuery) matches(z *Zone) bool {
	return (q.ServerID == uuid.Nil || z.ServerID == q.ServerID) && (q.Kind == "" || q.Kind == z.Kind) && (q.Search == "" || strings.Contains(strings.ToLower(z.ZoneName), q.Search))
}

func compareZone(a, b *Zone) int {
	return cmp.Or(strings.Compare(a.ZoneName, b.ZoneName), strings.Compare(a.ServerName, b.ServerName), slices.Compare(a.ServerID[:], b.ServerID[:]), strings.Compare(a.ZoneID, b.ZoneID))
}

func directoryPage(view Snapshot, env uuid.UUID, scope db.EnvironmentTargets, actor authz.Principal, q DirectoryQuery) (Directory, error) {
	if q.Limit == 0 {
		q.Limit = 50
	}
	if q.Limit < 1 || q.Limit > 100 {
		return Directory{}, server.ErrServerInput
	}
	q.Search = strings.ToLower(strings.TrimSpace(q.Search))
	resolved := resolve(view, env, scope)
	result := Directory{Complete: !resolved.incomplete}
	kinds := map[string]bool{}
	groups := make(map[*Zone][]resolvedZone)
	for _, z := range resolved.zones {
		kinds[z.Kind] = true
		key := cmp.Or(z.primary(), z.Zone)
		groups[key] = append(groups[key], z)
	}
	for _, item := range resolved.servers {
		result.RefreshPending = result.RefreshPending || item.RefreshPending && !item.RefreshFailed
		result.RefreshFailed = result.RefreshFailed || item.RefreshFailed
		if !item.expiresAt.IsZero() && (result.ExpiresAt == nil || item.expiresAt.Before(*result.ExpiresAt)) {
			result.ExpiresAt = &item.expiresAt
		}
	}
	result.Kinds = slices.Sorted(maps.Keys(kinds))
	rows := make([][]resolvedZone, 0, len(groups))
	for key, copies := range groups {
		slices.SortFunc(copies, func(a, b resolvedZone) int {
			if matches := q.matches(a.Zone); matches != q.matches(b.Zone) {
				if matches {
					return -1
				}
				return 1
			}
			if a.Zone == key && b.Zone != key {
				return -1
			}
			if b.Zone == key && a.Zone != key {
				return 1
			}
			return compareZone(a.Zone, b.Zone)
		})
		if q.matches(copies[0].Zone) {
			rows = append(rows, copies)
		}
	}
	slices.SortFunc(rows, func(a, b []resolvedZone) int { return compareZone(a[0].Zone, b[0].Zone) })
	// Bind continuation to the visible result, independent of sample ages,
	// report publication IDs and unrelated activity on hidden zones.
	cursor := q.Cursor
	q.Cursor = ""
	h := sha256.New()
	encoder := json.NewEncoder(h)
	// Parent references are composite keys. Keep the revision stable across
	// map iteration orders and distinguish unrestricted from empty scope.
	parents := scope.Parents()
	if err := encoder.Encode([]any{actor, env, q, parents}); err != nil {
		return Directory{}, err
	}
	for _, parent := range parents {
		if err := encoder.Encode(scope[parent]); err != nil {
			return Directory{}, err
		}
	}
	for _, row := range rows {
		if err := encoder.Encode(row[0].primary() == nil); err != nil {
			return Directory{}, err
		}
		for _, z := range row {
			if err := encoder.Encode(z.link()); err != nil {
				return Directory{}, err
			}
		}
	}
	result.Revision = base64.RawURLEncoding.EncodeToString(h.Sum(nil))
	var start, offset int
	next := func(i, j int) string { return fmt.Sprintf("%s.%d.%d", result.Revision, i, j) }
	if cursor != "" {
		_, err := fmt.Sscanf(strings.TrimPrefix(cursor, result.Revision), ".%d.%d", &start, &offset)
		if err != nil || start < 0 || start >= len(rows) || offset < 0 || offset >= len(rows[start]) || cursor != next(start, offset) {
			return Directory{}, ErrDirectoryChanged
		}
	}
	// Provider strings are bounded by contract. Cap both the number of copies
	// and their total encoded size, including a large fan-in of source links.
	const pageBudget = 1 << 20
	budget := pageBudget
	for i := start; i < len(rows); i++ {
		if len(result.Rows) == q.Limit {
			result.Next = next(i, 0)
			break
		}
		copies := rows[i]
		row := DirectoryRow{Unresolved: copies[0].primary() == nil}
		for j := offset; j < len(copies); j++ {
			z := copies[j].observation(server.DNSSECUnavailable)
			copy := copies[j].link()
			copy.DNSSEC, copy.Serial, copy.Counts = z.DNSSEC, z.serial, z.Counts
			encoded, err := json.Marshal(copy)
			if err != nil || len(encoded)+512 > pageBudget {
				return Directory{}, ErrUnavailable
			}
			if len(row.Copies) == 32 || budget < len(encoded)+512 {
				result.Next = next(i, j)
				if len(row.Copies) > 0 {
					row.MoreCopies = true
					result.Rows = append(result.Rows, row)
				}
				return result, nil
			}
			budget -= len(encoded) + 512
			row.Copies = append(row.Copies, copy)
		}
		result.Rows = append(result.Rows, row)
		offset = 0
	}
	return result, nil
}
