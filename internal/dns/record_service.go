package dns

import (
	"context"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
)

func (s *Service) CreateRecord(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string, input connector.IndividualRecordInput) (connector.IndividualRecord, error) {
	return s.writeRecord(ctx, actor, environmentID, serverID, zoneID, "", audit.ActionRecordCreate, input)
}

func (s *Service) UpdateRecord(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID, recordID string, input connector.IndividualRecordInput) (connector.IndividualRecord, error) {
	if !validRecordID(recordID) {
		return connector.IndividualRecord{}, ErrZoneInput
	}
	return s.writeRecord(ctx, actor, environmentID, serverID, zoneID, recordID, audit.ActionRecordUpdate, input)
}

func (s *Service) writeRecord(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID, recordID string, action audit.Action, input connector.IndividualRecordInput) (connector.IndividualRecord, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) {
		return connector.IndividualRecord{}, ErrZoneInput
	}
	input, err := validateRecordInput(input)
	if err != nil {
		return connector.IndividualRecord{}, err
	}
	if !canCreateRecordType(input.Type) {
		return connector.IndividualRecord{}, ErrZoneUnsupported
	}
	return runMutation(ctx, s, func(ctx context.Context) (connector.IndividualRecord, error) {
		details := map[string]string{"zone_id": zoneID, "record_name": input.Name, "record_type": input.Type}
		if recordID != "" {
			details["record_id"] = recordID
		}
		handle, err := s.startAudit(ctx, actor, environmentID, serverID, action, recordID, zoneID, "", "", details)
		if err != nil {
			return connector.IndividualRecord{}, err
		}
		client, err := s.recordMutationClient(ctx, actor, environmentID, serverID, zoneID)
		if err != nil {
			s.finishAudit(ctx, handle, err, audit.Completion{})
			return connector.IndividualRecord{}, err
		}
		var record connector.IndividualRecord
		if recordID == "" {
			record, err = client.CreateRecord(ctx, zoneID, input)
		} else {
			record, err = client.UpdateRecord(ctx, zoneID, recordID, input)
		}
		if err != nil {
			mapped := mapMutationError(err)
			s.finishAudit(ctx, handle, mapped, audit.Completion{})
			return connector.IndividualRecord{}, mapped
		}
		if !validRecordID(record.ID) || recordID != "" && record.ID != recordID {
			s.finishAudit(ctx, handle, ErrZoneMutationUncertain, audit.Completion{})
			return connector.IndividualRecord{}, ErrZoneMutationUncertain
		}
		details["record_id"], details["record_name"], details["record_type"] = record.ID, record.Name, record.Type
		s.finishAudit(ctx, handle, nil, audit.Completion{ResourceID: record.ID, Details: details})
		return record, nil
	})
}

func (s *Service) DeleteRecord(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID, recordID string) error {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) || !validRecordID(recordID) {
		return ErrZoneInput
	}
	return s.lockMutation(ctx, func(ctx context.Context) error {
		details := map[string]string{"zone_id": zoneID, "record_id": recordID}
		handle, err := s.startAudit(ctx, actor, environmentID, serverID, audit.ActionRecordDelete, recordID, zoneID, "", "", details)
		if err != nil {
			return err
		}
		client, err := s.recordMutationClient(ctx, actor, environmentID, serverID, zoneID)
		if err == nil {
			if upstream := client.DeleteRecord(ctx, zoneID, recordID); upstream != nil {
				err = mapMutationError(upstream)
			}
		}
		s.finishAudit(ctx, handle, err, audit.Completion{})
		return err
	})
}

func (s *Service) recordMutationClient(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID string) (connector.IndividualRecordOperations, error) {
	client, err := s.zoneMutationClient(ctx, actor, environmentID, serverID, zoneID)
	if err != nil {
		return nil, err
	}
	records, ok := client.(connector.IndividualRecordOperations)
	if !ok {
		return nil, ErrZoneUnsupported
	}
	return records, nil
}

func validRecordID(id string) bool {
	return authz.ValidZoneID(id)
}

func validateRecordInput(input connector.IndividualRecordInput) (connector.IndividualRecordInput, error) {
	name, rrType, err := canonicalRRsetIdentity(input.Name, input.Type)
	if err != nil || input.TTL < 0 || input.TTL > maxRRsetTTL ||
		input.AutomaticTTL && input.TTL != 0 || len(input.Comments) > maxRRsetComments {
		return connector.IndividualRecordInput{}, ErrZoneInput
	}
	if err := validateRRsetRecord(rrType, input.Content); err != nil {
		return connector.IndividualRecordInput{}, err
	}
	for _, comment := range input.Comments {
		if err := validateRRsetComment(Comment(comment)); err != nil {
			return connector.IndividualRecordInput{}, err
		}
	}
	input.Name, input.Type = name, rrType
	return input, nil
}
