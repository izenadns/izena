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
	return runMutation(ctx, s, func(ctx context.Context) (RRset, error) {
		auditHandle, err := s.startAudit(ctx, actor, environmentID, serverID, audit.ActionRRsetReplace, rrsetAuditResourceID(validated.Name, validated.Type), zoneID, validated.Name, validated.Type, map[string]string{"rrset_name": validated.Name, "rrset_type": validated.Type, "zone_id": zoneID})
		if err != nil {
			return RRset{}, err
		}
		mutator, err := s.zoneMutationClient(ctx, actor, environmentID, serverID, zoneID)
		if err != nil {
			s.finishAudit(ctx, auditHandle, err, audit.Completion{})
			return RRset{}, err
		}
		if err := mutator.ReplaceRRset(ctx, zoneID, connector.RRsetReplaceInput{
			Name: validated.Name, Type: validated.Type, TTL: validated.TTL, AutomaticTTL: validated.AutomaticTTL,
			Records: validated.Records, Comments: connectorComments(validated.Comments),
		}); err != nil {
			mapped := mapMutationError(err)
			s.finishAudit(ctx, auditHandle, mapped, audit.Completion{})
			return RRset{}, mapped
		}
		value, err := mutator.GetRRset(ctx, zoneID, validated.Name, validated.Type)
		if err != nil {
			mapped := errors.Join(ErrZoneMutationUncertain, mapReaderError(err))
			s.finishAudit(ctx, auditHandle, mapped, audit.Completion{})
			return RRset{}, mapped
		}
		s.finishAudit(ctx, auditHandle, nil, audit.Completion{Details: map[string]string{"rrset_name": value.Name, "rrset_type": value.Type, "zone_id": zoneID}})
		return mapRRset(value), nil
	})
}

func (s *Service) DeleteRRset(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID, name, rrType string) error {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) {
		return ErrZoneInput
	}
	name, rrType, err := canonicalRRsetIdentity(name, rrType)
	if err != nil {
		return err
	}
	return s.lockMutation(ctx, func(ctx context.Context) error {
		auditHandle, err := s.startAudit(ctx, actor, environmentID, serverID, audit.ActionRRsetDelete, rrsetAuditResourceID(name, rrType), zoneID, name, rrType, map[string]string{"rrset_name": name, "rrset_type": rrType, "zone_id": zoneID})
		if err != nil {
			return err
		}
		mutator, err := s.zoneMutationClient(ctx, actor, environmentID, serverID, zoneID)
		if err != nil {
			s.finishAudit(ctx, auditHandle, err, audit.Completion{})
			return err
		}
		if err := mutator.DeleteRRset(ctx, zoneID, name, rrType); err != nil {
			mapped := mapMutationError(err)
			s.finishAudit(ctx, auditHandle, mapped, audit.Completion{})
			return mapped
		}
		s.finishAudit(ctx, auditHandle, nil, audit.Completion{Details: map[string]string{"rrset_name": name, "rrset_type": rrType, "zone_id": zoneID}})
		return nil
	})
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

func mapRRset(value connector.RRset) RRset {
	records := make([]Record, 0, len(value.Records))
	for _, record := range value.Records {
		records = append(records, Record{Content: record.Content, Disabled: record.Disabled})
	}
	comments := make([]Comment, 0, len(value.Comments))
	for _, comment := range value.Comments {
		comments = append(comments, Comment{Content: comment.Content, Account: comment.Account, ModifiedAt: comment.ModifiedAt})
	}
	return RRset{Name: value.Name, Type: value.Type, TTL: value.TTL, AutomaticTTL: value.AutomaticTTL, Records: records, Comments: comments}
}
