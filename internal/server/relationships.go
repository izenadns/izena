package server

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/requestcontext"
)

type Relationships struct {
	Revision         string
	Members          []Member
	Listeners        []string
	StorageConfirmed bool
}

func (s *Service) relationshipsFor(ctx context.Context, actor authz.Principal, env, id uuid.UUID, expected string) (db.ServerRecord, Relationships, error) {
	var view Relationships
	if err := s.authorizeEnvironmentManager(ctx, actor, authz.RelationOwner, env); err != nil {
		return db.ServerRecord{}, view, err
	}
	r, err := s.serverRecord(ctx, env, id)
	if err != nil {
		return r, view, err
	}
	listeners, err := s.store.TransferListeners(ctx, env, []uuid.UUID{id})
	if err != nil {
		return r, view, err
	}
	for _, l := range listeners {
		view.Listeners = append(view.Listeners, l.Address)
	}
	view.StorageConfirmed = r.StorageConfirmed
	view.Revision, err = s.revision("server-relationships", env, id, r.Name, r.ConfigurationUpdatedAt.UnixMicro(), r.StorageConfirmed, view.Listeners, memberNames(r.Members))
	if err == nil && expected != "" && view.Revision != expected {
		err = ErrServerChanged
	}
	return r, view, err
}

func (s *Service) Relationships(ctx context.Context, actor authz.Principal, env, id uuid.UUID) (Relationships, error) {
	r, view, err := s.relationshipsFor(ctx, actor, env, id, "")
	if err != nil {
		return Relationships{}, err
	}
	fields := s.providerDescription(r.ProviderID).ConnectionFields
	for _, m := range r.Members {
		settings, configured := publicSettings(fields, m)
		view.Members = append(view.Members, Member{
			ID: m.ID, Name: m.Name, Settings: settings, ConfiguredFields: configured,
			LastTestStatus: cloneString(m.LastTestStatus), LastTestCode: cloneString(m.LastTestCode), LastTestedAt: cloneTime(m.LastTestedAt),
		})
	}
	return view, nil
}

func memberNames(members []db.ServerEndpoint) []string {
	names := make([]string, len(members))
	for i, m := range members {
		names[i] = m.Name
	}
	return names
}

// A probe can take time. Resolve the owner and revision again inside the
// mutation lock, before applying changes to the current registration.
func (s *Service) changeRelationships(ctx context.Context, actor authz.Principal, env, id uuid.UUID, revision string, apply func(context.Context, db.ServerRecord) error) error {
	return s.locker.Lock(ctx, func(ctx context.Context) error {
		ctx = authz.FreshRead(ctx)
		r, _, err := s.relationshipsFor(ctx, actor, env, id, revision)
		if err != nil {
			return err
		}
		return apply(ctx, r)
	})
}

// The owner declares addresses for the entire environment. We never dial them.
func (s *Service) ReplaceListeners(ctx context.Context, actor authz.Principal, env, id uuid.UUID, revision string, addresses []string) error {
	if revision == "" {
		return ErrServerInput
	}
	for i, raw := range addresses {
		address, err := netip.ParseAddrPort(raw)
		if err != nil || address.Port() == 0 || address.Addr().Zone() != "" || address.Addr().Unmap().IsUnspecified() || address.Addr().Unmap().IsMulticast() {
			return ErrServerInput
		}
		addresses[i] = netip.AddrPortFrom(address.Addr().Unmap(), address.Port()).String()
	}
	slices.Sort(addresses)
	return s.changeRelationships(ctx, actor, env, id, revision, func(ctx context.Context, r db.ServerRecord) error {
		if len(addresses) > 0 && (!s.providerDescription(r.ProviderID).Transfers || r.TargetKey == "" || r.InvalidBinding || len(r.Members) > 0 && !r.StorageConfirmed) {
			return ErrServerInput
		}
		return s.store.ReplaceTransferListeners(ctx, env, id, addresses)
	})
}

func memberIndex(r db.ServerRecord, id uuid.UUID) int {
	return slices.IndexFunc(r.Members, func(m db.ServerEndpoint) bool { return m.ID == id })
}

type AttachInput struct {
	Revision   string
	Name       string
	Connection ProviderConfiguration
}

func (s *Service) PrepareAttach(ctx context.Context, actor authz.Principal, env, id uuid.UUID, in AttachInput) (uuid.UUID, func(context.Context) error, error) {
	if in.Revision == "" {
		return uuid.Nil, nil, ErrServerInput
	}
	var keep db.ServerRecord
	err := s.locker.WithResourceAccess(ctx, actor, func(ctx context.Context) error {
		var err error
		keep, _, err = s.relationshipsFor(ctx, actor, env, id, in.Revision)
		if err != nil {
			return err
		}
		return s.checkAliases(ctx, actor, keep)
	})
	if err != nil {
		return uuid.Nil, nil, err
	}
	if !s.providerDescription(keep.ProviderID).SharedStorage || keep.InvalidBinding || len(keep.Members) > 0 && !keep.StorageConfirmed {
		return uuid.Nil, nil, ErrServerConflict
	}
	name := strings.TrimSpace(in.Name)
	if !validConnectionName(name) || in.Connection.Provider != keep.ProviderID {
		return uuid.Nil, nil, ErrServerInput
	}
	candidate, err := s.newEndpoint(ctx, name, in.Connection)
	if err != nil {
		return uuid.Nil, nil, err
	}
	members := slices.Clone(keep.MembersOrSelf())
	for _, m := range members {
		if m.TargetKey == candidate.TargetKey || strings.EqualFold(candidate.Name, m.Name) {
			return uuid.Nil, nil, ErrServerConflict
		}
	}
	members = append(members, candidate)
	if err = s.validateMembers(ctx, actor, keep, members); err != nil {
		return uuid.Nil, nil, err
	}
	return candidate.ID, func(ctx context.Context) error {
		return s.changeRelationships(ctx, actor, env, id, in.Revision, func(ctx context.Context, current db.ServerRecord) error {
			if !sameHealth(keep, current) {
				return ErrServerChanged
			}
			current.Members, current.StorageConfirmed = members, true
			return s.saveMembers(ctx, actor, current)
		})
	}, nil
}

func sameDiagnostics(a, b db.ServerRecord) bool {
	if a.LastTestedAt == nil || b.LastTestedAt == nil {
		return a.LastTestedAt == b.LastTestedAt
	}
	return a.LastTestedAt.Equal(*b.LastTestedAt)
}

// A known conflict needs an owner decision and a fresh comparison. A
// successful connectivity test alone never restores this assurance.
func (s *Service) PrepareConfirmation(ctx context.Context, actor authz.Principal, env, id uuid.UUID, revision string, confirmed bool) (func(context.Context) error, error) {
	if revision == "" {
		return nil, ErrServerInput
	}
	r, err := s.memberInput(ctx, actor, env, id, revision)
	if err != nil {
		return nil, err
	}
	if len(r.Members) == 0 {
		return nil, ErrServerInput
	}
	if confirmed {
		if err = s.validateMembers(ctx, actor, r, r.Members); err != nil {
			return nil, err
		}
	}
	return func(ctx context.Context) error {
		return s.changeRelationships(ctx, actor, env, id, revision, func(ctx context.Context, current db.ServerRecord) error {
			if confirmed {
				if !sameDiagnostics(current, r) {
					return ErrServerChanged
				}
				current.Members = r.Members
			}
			current.StorageConfirmed = confirmed
			return s.saveMembers(ctx, actor, current)
		})
	}, nil
}

func (s *Service) PrepareUpdateMember(ctx context.Context, actor authz.Principal, env, id, endpoint uuid.UUID, revision string, input UpdateInput) (func(context.Context) error, error) {
	if revision == "" || input.Name == nil && input.Connection == nil {
		return nil, ErrServerInput
	}
	r, err := s.memberInput(ctx, actor, env, id, revision)
	if err != nil {
		return nil, err
	}
	index := memberIndex(r, endpoint)
	if index < 0 {
		return nil, ErrServerNotFound
	}
	selected := r.Members[index]
	if input.Name != nil {
		selected.Name = strings.TrimSpace(*input.Name)
		if !validConnectionName(selected.Name) {
			return nil, ErrServerInput
		}
	}
	changed, err := s.applyConnectionPatch(ctx, r.ProviderID, &selected, input.Connection)
	if err != nil {
		return nil, err
	}
	for i, m := range r.Members {
		if i != index && strings.EqualFold(m.Name, selected.Name) {
			return nil, ErrServerConflict
		}
	}
	if changed {
		// Repair a single credential even when its peers cannot connect. The
		// ordinary recovery check admits the endpoint after storage validation.
		if _, err = s.probeCatalog(ctx, actor, r, selected); err != nil {
			return nil, err
		}
	}
	return func(ctx context.Context) error {
		return s.changeRelationships(ctx, actor, env, id, revision, func(ctx context.Context, current db.ServerRecord) error {
			if !changed {
				current.Members[index].Name = selected.Name
				return s.store.RenameMember(ctx, current)
			}
			selected.LastTestStatus = stringPointer("failed")
			selected.LastTestCode = stringPointer("validation_pending")
			if dereferenceString(current.Members[index].LastTestCode) == "storage_mismatch" {
				selected.LastTestCode = stringPointer("storage_mismatch")
			}
			current.Members[index] = selected
			return s.saveMembers(ctx, actor, current)
		})
	}, nil
}

func (s *Service) RemoveMember(ctx context.Context, actor authz.Principal, env, id, endpoint uuid.UUID, revision string) error {
	if revision == "" {
		return ErrServerInput
	}
	return s.changeRelationships(ctx, actor, env, id, revision, func(ctx context.Context, r db.ServerRecord) error {
		index := memberIndex(r, endpoint)
		if index < 0 {
			return ErrServerNotFound
		}
		if len(r.Members) == 1 {
			return ErrServerConflict
		}
		r.Members = slices.Delete(r.Members, index, index+1)
		return s.saveMembers(ctx, actor, r)
	})
}

func (s *Service) saveMembers(ctx context.Context, actor authz.Principal, r db.ServerRecord) error {
	if err := s.checkAliases(ctx, actor, r); err != nil {
		return err
	}
	status, code := aggregateHealth(r, nil)
	r.LastTestStatus, r.LastTestCode = &status, code
	if err := s.invalidateZoneGrantValidation(ctx, zoneGrantRevisionKey(r.ProviderID, r.TargetKey)); err != nil {
		return err
	}
	return s.store.SaveMembers(ctx, r)
}

// Compare complete inventories without issuing one request per zone. The
// owner's storage declaration is still necessary even for identical catalogs.
func (s *Service) memberCatalog(ctx context.Context, providerID string, endpoint db.ServerEndpoint) (string, error) {
	ctx = requestcontext.WithSharedRoute(ctx)
	client, err := s.connect(providerID, endpoint)
	if err != nil {
		return "", err
	}
	caps, err := client.Capabilities(ctx)
	if err != nil {
		return "", err
	}
	if len(caps.ZoneKinds) == 0 || len(caps.RecordTypes) == 0 {
		return "", ErrServerConflict
	}
	reader, ok := client.(connector.InventoryReader)
	if !ok {
		reader = standardInventory{client, caps.RecordModel}
	}
	catalog, err := readCatalog(ctx, reader)
	if err != nil {
		return "", err
	}
	for _, z := range catalog.Zones {
		if inventoryApex(z.Name) == "" || z.Kind == "unknown" || z.Transfer != nil && (z.Transfer.View == "" || z.Transfer.Class == "") {
			return "", ErrServerConflict
		}
	}
	return s.revision("storage-catalog", caps, catalog.Zones)
}

func (s *Service) probeCatalog(ctx context.Context, actor authz.Principal, registration db.ServerRecord, candidate db.ServerEndpoint) (string, error) {
	var digest string
	err := s.probe(ctx, actor, registration.ProviderID, func(ctx context.Context) error {
		if err := s.authorizeEnvironmentManager(ctx, actor, authz.RelationOwner, registration.EnvironmentID); err != nil {
			return err
		}
		return s.checkRegistration(ctx, registration)
	}, func() error {
		var err error
		digest, err = s.memberCatalog(ctx, registration.ProviderID, candidate)
		return err
	})
	return digest, err
}

func (s *Service) validateMembers(ctx context.Context, actor authz.Principal, r db.ServerRecord, members []db.ServerEndpoint) error {
	before, err := s.catalogRevision(ctx, r)
	if err != nil {
		return err
	}
	var signature string
	var checkedInstalled bool
	checks := make([]memberCheck, len(r.Members))
	for i, m := range r.Members {
		checks[i].survivor = r.StorageConfirmed && m.Eligible()
	}
	for i, m := range members {
		installed := memberIndex(r, m.ID)
		digest, err := s.probeCatalog(ctx, actor, r, m)
		if err != nil {
			// A candidate cannot disqualify an installed endpoint.
			if installed >= 0 && ctx.Err() == nil && TransportFailure(err) {
				if lost := s.MarkTransportLoss(ctx, r, m.ID); lost != nil {
					return lost
				}
			}
			if installed >= 0 && errors.Is(err, connector.ErrAuthentication) {
				s.InvalidateZoneReads(ctx, r.ID, "")
			}
			return err
		}
		if digest == "" {
			return ErrServerConflict
		}
		if installed >= 0 {
			checks[installed].Status, checks[installed].Code, checks[installed].signature = "passed", stringPointer("ok"), digest
		}
		if i > 0 && digest != signature {
			// Only disagreement between two installed routes can change
			// routing, regardless of which endpoint was checked first.
			if installed >= 0 && checkedInstalled {
				result := decideHealth(r, checks)
				result.CatalogRevision = before
				if _, err := s.persistTestResultAt(ctx, r, result, false); err != nil {
					return err
				}
			}
			return ErrServerConflict
		}
		checkedInstalled = checkedInstalled || installed >= 0
		signature = digest
	}
	now := time.Now().UTC()
	for i := range members {
		members[i].LastTestedAt = &now
		members[i].LastTestStatus = stringPointer("passed")
		members[i].LastTestCode = stringPointer("ok")
	}
	return nil
}

func (s *Service) memberInput(ctx context.Context, actor authz.Principal, env, id uuid.UUID, expected string) (db.ServerRecord, error) {
	var r db.ServerRecord
	err := s.locker.WithResourceAccess(ctx, actor, func(ctx context.Context) error {
		var err error
		r, _, err = s.relationshipsFor(ctx, actor, env, id, expected)
		return err
	})
	return r, err
}

func (s *Service) checkAliases(ctx context.Context, actor authz.Principal, r db.ServerRecord) error {
	aliases, err := s.store.ServerRegistrationsByTarget(ctx, r.ProviderID, r.TargetKey)
	if err != nil {
		return err
	}
	for _, alias := range aliases {
		if alias.EnvironmentID != r.EnvironmentID {
			if err := s.authorizeEnvironmentManager(ctx, actor, authz.RelationOwner, alias.EnvironmentID); err != nil {
				return authz.ErrForbidden
			}
		}
	}
	return nil
}
