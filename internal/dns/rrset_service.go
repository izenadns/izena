package dns

import (
	"context"
	"errors"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
)

func (s *Service) ReplaceRRset(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string, input RRsetReplaceInput) (RRset, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) {
		return RRset{}, ErrZoneInput
	}
	validated, err := validateRRsetReplaceInput(input)
	if err != nil {
		return RRset{}, err
	}
	if validated.Type != "SOA" && !canCreateRecordType(validated.Type) {
		return RRset{}, ErrZoneUnsupported
	}
	op := s.mutation(ctx, actor, environmentID, serverID, audit.ActionRRsetReplace, rrsetAuditResourceID(validated.Name, validated.Type), zoneID, validated.Name, validated.Type, map[string]string{"rrset_name": validated.Name, "rrset_type": validated.Type, "zone_id": zoneID})
	return runMutation(ctx, op, func(ctx context.Context) (RRset, error) { return op.replaceRRset(ctx, validated) })
}

func (s *execution) replaceRRset(ctx context.Context, validated RRsetReplaceInput) (RRset, error) {
	zoneID := s.intent.ZoneID
	mutator, err := s.zoneMutationClient(ctx)
	if err != nil {
		return RRset{}, err
	}
	if err := s.guard(ctx); err != nil {
		return RRset{}, err
	}
	if err := mutator.ReplaceRRset(ctx, zoneID, connector.RRsetReplaceInput{
		Name: validated.Name, Type: validated.Type, TTL: validated.TTL, AutomaticTTL: validated.AutomaticTTL,
		Records: validated.Records, Comments: connectorComments(validated.Comments),
	}); err != nil {
		return RRset{}, mapMutationError(err)
	}
	value, err := mutator.GetRRset(ctx, zoneID, validated.Name, validated.Type)
	if err != nil {
		mapped := errors.Join(ErrZoneMutationUncertain, mapReaderError(err))
		return RRset{}, mapped
	}
	s.completion = audit.Completion{Details: map[string]string{"rrset_name": value.Name, "rrset_type": value.Type, "zone_id": zoneID}}
	return value, nil
}

func (s *Service) DeleteRRset(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID, name, rrType string) error {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) {
		return ErrZoneInput
	}
	name, rrType, err := canonicalRRsetIdentity(name, rrType)
	if err != nil {
		return err
	}
	op := s.mutation(ctx, actor, environmentID, serverID, audit.ActionRRsetDelete, rrsetAuditResourceID(name, rrType), zoneID, name, rrType, map[string]string{"rrset_name": name, "rrset_type": rrType, "zone_id": zoneID})
	return op.execute(ctx, op.deleteRRset)
}

func (s *execution) deleteRRset(ctx context.Context) error {
	zoneID := s.intent.ZoneID
	name, rrType := s.intent.RRsetName, s.intent.RRsetType
	mutator, err := s.zoneMutationClient(ctx)
	if err != nil {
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

func connectorComments(values []Comment) []connector.Comment {
	result := make([]connector.Comment, 0, len(values))
	for _, value := range values {
		result = append(result, connector.Comment{Content: value.Content, Account: value.Account, ModifiedAt: value.ModifiedAt})
	}
	return result
}
