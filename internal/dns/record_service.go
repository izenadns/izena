package dns

import (
	"context"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
)

func (s *Service) CreateRecord(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID, expected string, input connector.IndividualRecordInput) (SavedRecord, error) {
	return s.writeRecord(ctx, actor, environmentID, serverID, zoneID, "", expected, audit.ActionRecordCreate, input)
}

func (s *Service) UpdateRecord(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID, recordID, expected string, input connector.IndividualRecordInput) (SavedRecord, error) {
	if !validRecordID(recordID) {
		return SavedRecord{}, ErrZoneInput
	}
	return s.writeRecord(ctx, actor, environmentID, serverID, zoneID, recordID, expected, audit.ActionRecordUpdate, input)
}

func (s *Service) writeRecord(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID, recordID, expected string, action audit.Action, input connector.IndividualRecordInput) (SavedRecord, error) {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) {
		return SavedRecord{}, ErrZoneInput
	}
	input, err := validateRecordInput(input)
	if err != nil {
		return SavedRecord{}, err
	}
	if !canCreateRecordType(input.Type) {
		return SavedRecord{}, ErrZoneUnsupported
	}
	details := map[string]string{"zone_id": zoneID, "record_name": input.Name, "record_type": input.Type}
	if recordID != "" {
		details["record_id"] = recordID
	}
	op := s.mutation(ctx, actor, environmentID, serverID, action, recordID, zoneID, "", "", details)
	op.expected = expected
	return runMutation(ctx, op, func(ctx context.Context) (SavedRecord, error) { return op.writeRecord(ctx, input) })
}

func (s *execution) writeRecord(ctx context.Context, input connector.IndividualRecordInput) (SavedRecord, error) {
	zoneID := s.intent.ZoneID
	recordID := s.intent.ResourceID
	client, err := s.recordMutationClient(ctx)
	if err != nil {
		return SavedRecord{}, err
	}
	if err := s.checkRecord(ctx, client); err != nil {
		return SavedRecord{}, err
	}
	if err := s.guard(ctx); err != nil {
		return SavedRecord{}, err
	}
	var record connector.IndividualRecord
	if recordID == "" {
		record, err = client.CreateRecord(ctx, zoneID, input)
	} else {
		record, err = client.UpdateRecord(ctx, zoneID, recordID, input)
	}
	if err != nil {
		return SavedRecord{}, mapMutationError(err)
	}
	if !validRecordID(record.ID) || recordID != "" && record.ID != recordID {
		return SavedRecord{}, ErrZoneMutationUncertain
	}
	details := map[string]string{"zone_id": zoneID, "record_id": record.ID, "record_name": record.Name, "record_type": record.Type}
	s.completion = audit.Completion{ResourceID: record.ID, Details: details}
	version, err := s.recordVersion(s.binding, record)
	if err != nil {
		return SavedRecord{}, ErrZoneMutationUncertain
	}
	return SavedRecord{IndividualRecord: record, ResourceVersion: version}, nil
}

func (s *Service) DeleteRecord(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, zoneID, recordID, expected string) error {
	if environmentID == uuid.Nil || serverID == uuid.Nil || !authz.ValidZoneID(zoneID) || !validRecordID(recordID) {
		return ErrZoneInput
	}
	details := map[string]string{"zone_id": zoneID, "record_id": recordID}
	op := s.mutation(ctx, actor, environmentID, serverID, audit.ActionRecordDelete, recordID, zoneID, "", "", details)
	op.expected = expected
	return op.execute(ctx, op.deleteRecord)
}

func (s *execution) deleteRecord(ctx context.Context) error {
	zoneID := s.intent.ZoneID
	recordID := s.intent.ResourceID
	client, err := s.recordMutationClient(ctx)
	if err == nil {
		if err := s.checkRecord(ctx, client); err != nil {
			return err
		}
		if err := s.guard(ctx); err != nil {
			return err
		}
		if upstream := client.DeleteRecord(ctx, zoneID, recordID); upstream != nil {
			err = mapMutationError(upstream)
		}
	}
	return err
}

func (s *execution) recordMutationClient(ctx context.Context) (connector.IndividualRecordOperations, error) {
	client, err := s.zoneMutationClient(ctx)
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
		if err := validateRRsetComment(comment); err != nil {
			return connector.IndividualRecordInput{}, err
		}
	}
	input.Name, input.Type = name, rrType
	return input, nil
}
