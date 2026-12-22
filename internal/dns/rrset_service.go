package dns

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
)

func (s *Service) ReplaceRRset(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID, expected string, input RRsetReplaceInput) (SavedRRset, error) {
	return s.saveSet(ctx, actor, environmentID, serverID, zoneID, expected, input, nil)
}

func (s *Service) PatchMembers(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID, expected string, patch MemberPatch) (SavedRRset, error) {
	if strings.HasPrefix(expected, "create.") || len(patch.Changes) == 0 || len(patch.Changes) > maxRRsetRecords ||
		(patch.Base.Type != "A" && patch.Base.Type != "AAAA") {
		return SavedRRset{}, ErrZoneInput
	}
	for _, change := range patch.Changes {
		if change.Original == nil && change.Replacement == nil {
			return SavedRRset{}, ErrZoneInput
		}
	}
	return s.saveSet(ctx, actor, environmentID, serverID, zoneID, expected, replaceInput(patch.Base), &patch)
}

func (s *Service) saveSet(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID, expected string, input RRsetReplaceInput, patch *MemberPatch) (SavedRRset, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) {
		return SavedRRset{}, ErrZoneInput
	}
	validated, err := validateRRsetReplaceInput(input)
	if err != nil {
		return SavedRRset{}, err
	}
	if validated.Type != "SOA" && !canCreateRecordType(validated.Type) {
		return SavedRRset{}, ErrZoneUnsupported
	}
	op := s.mutation(ctx, actor, environmentID, serverID, audit.ActionRRsetReplace, rrsetAuditResourceID(validated.Name, validated.Type), zoneID, validated.Name, validated.Type, map[string]string{"rrset_name": validated.Name, "rrset_type": validated.Type, "zone_id": zoneID})
	op.expected = expected
	return runMutation(ctx, op, func(ctx context.Context) (SavedRRset, error) { return op.replaceRRset(ctx, validated, patch) })
}

func (s *execution) replaceRRset(ctx context.Context, validated RRsetReplaceInput, patch *MemberPatch) (SavedRRset, error) {
	zoneID := s.intent.ZoneID
	mutator, err := s.zoneMutationClient(ctx)
	if err != nil {
		return SavedRRset{}, err
	}
	merged, err := s.checkSet(ctx, mutator, strings.HasPrefix(s.expected, "create."), patch)
	if err != nil {
		return SavedRRset{}, err
	}
	if patch != nil {
		validated = merged
	}
	if err := s.guard(ctx); err != nil {
		return SavedRRset{}, err
	}
	if err := mutator.ReplaceRRset(ctx, zoneID, connector.RRsetReplaceInput{
		Name: validated.Name, Type: validated.Type, TTL: validated.TTL, AutomaticTTL: validated.AutomaticTTL,
		Records: validated.Records, Comments: validated.Comments,
	}); err != nil {
		return SavedRRset{}, mapMutationError(err)
	}
	value, err := mutator.GetRRset(ctx, zoneID, validated.Name, validated.Type)
	if err != nil {
		mapped := errors.Join(ErrZoneMutationUncertain, mapReaderError(err))
		return SavedRRset{}, mapped
	}
	s.completion = audit.Completion{Details: map[string]string{"rrset_name": value.Name, "rrset_type": value.Type, "zone_id": zoneID}}
	if !sameSet(value, validated.Name, validated.Type) {
		return SavedRRset{}, ErrZoneMutationUncertain
	}
	version, err := s.rrsetVersion(s.binding, value)
	if err != nil {
		return SavedRRset{}, ErrZoneMutationUncertain
	}
	return SavedRRset{RRset: value, ResourceVersion: version}, nil
}

func (s *Service) DeleteRRset(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID, name, rrType, expected string) error {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) {
		return ErrZoneInput
	}
	name, rrType, err := canonicalRRsetIdentity(name, rrType)
	if err != nil {
		return err
	}
	op := s.mutation(ctx, actor, environmentID, serverID, audit.ActionRRsetDelete, rrsetAuditResourceID(name, rrType), zoneID, name, rrType, map[string]string{"rrset_name": name, "rrset_type": rrType, "zone_id": zoneID})
	op.expected = expected
	return op.execute(ctx, op.deleteRRset)
}

func (s *execution) deleteRRset(ctx context.Context) error {
	zoneID := s.intent.ZoneID
	name, rrType := s.intent.RRsetName, s.intent.RRsetType
	mutator, err := s.zoneMutationClient(ctx)
	if err != nil {
		return err
	}
	if _, err := s.checkSet(ctx, mutator, false, nil); err != nil {
		return err
	}
	if err := s.guard(ctx); err != nil {
		return err
	}
	if err := mutator.DeleteRRset(ctx, zoneID, name, rrType); err != nil {
		return mapMutationError(err)
	}
	s.completion = audit.Completion{Details: map[string]string{"rrset_name": name, "rrset_type": rrType, "zone_id": zoneID}}
	return nil
}

// rrsetAuditResourceID keeps the convenient name/type identity for ordinary
// RRsets while leaving the dedicated rrset fields authoritative when the
// composite would exceed the audit resource-id bound.
func rrsetAuditResourceID(name, rrType string) string {
	resourceID := name + "/" + rrType
	if utf8.RuneCountInString(resourceID) > 255 {
		return ""
	}
	return resourceID
}
