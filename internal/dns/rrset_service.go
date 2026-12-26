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
	"github.com/izenadns/izena/internal/db"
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
	op := s.mutation(actor, environmentID, serverID, zoneID, expected, db.CountDispatch)
	event := rrsetAudit(audit.ActionRRsetReplace, zoneID, validated.Name, validated.Type)
	return runMutation(ctx, op, event, func(ctx context.Context) (SavedRRset, error) {
		return op.replaceRRset(ctx, validated, patch)
	})
}

func (s *execution) replaceRRset(ctx context.Context, validated RRsetReplaceInput, patch *MemberPatch) (SavedRRset, error) {
	zoneID := s.zoneID
	mutator := s.client
	merged, err := s.checkSet(ctx, mutator, validated.Name, validated.Type, strings.HasPrefix(s.expected, "create."), patch)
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
	version, err := s.rrsetVersion(s.target.Binding, value)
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
	op := s.mutation(actor, environmentID, serverID, zoneID, expected, db.CountDispatch)
	event := rrsetAudit(audit.ActionRRsetDelete, zoneID, name, rrType)
	return op.execute(ctx, event, func(ctx context.Context) error { return op.deleteRRset(ctx, name, rrType) })
}

func (s *execution) deleteRRset(ctx context.Context, name, rrType string) error {
	zoneID := s.zoneID
	mutator := s.client
	if _, err := s.checkSet(ctx, mutator, name, rrType, false, nil); err != nil {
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

func rrsetAudit(action audit.Action, zoneID, name, kind string) audit.Input {
	return audit.Input{
		Action: action, ResourceType: "rrset", ResourceID: rrsetAuditResourceID(name, kind),
		RRsetName: name, RRsetType: kind,
		Details: map[string]string{"rrset_name": name, "rrset_type": kind, "zone_id": zoneID},
	}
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
