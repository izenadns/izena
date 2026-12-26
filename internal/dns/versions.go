package dns

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/izenadns/izena-connector-interface/connector"
)

var (
	ErrVersionRequired = errors.New("DNS edit condition required")
	ErrVersionMismatch = errors.New("DNS record or connection changed")
	ErrMemberConflict  = errors.New("DNS member edit overlaps another change")
)

// Edit versions are computed on the authorized read and rechecked
// under the target lock. The binding is independent of other records.
type EditableZone struct {
	Zone
	RRsetVersions, RecordVersions []string
}

type SavedRRset struct {
	RRset
	ResourceVersion string
}

type SavedRecord struct {
	connector.IndividualRecord
	ResourceVersion string
}

func (s *Service) version(binding, kind string, value any) (string, error) {
	data, err := json.Marshal([]any{binding, value})
	if err != nil {
		return "", ErrZoneMalformed
	}
	mac, err := s.editKey.KeyedDigest("dns-"+kind+"-v1", data)
	if err != nil {
		return "", ErrZoneDependency
	}
	return base64.RawURLEncoding.EncodeToString(mac), nil
}

func typeIdentity(t string) string {
	t = strings.ToUpper(t)
	code, ok := strings.CutPrefix(t, "TYPE")
	if !ok {
		return t
	}
	n, err := strconv.ParseUint(code, 10, 16)
	if err != nil {
		return t
	}
	if kind := map[uint64]string{1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 35: "NAPTR", 39: "DNAME", 44: "SSHFP", 52: "TLSA", 64: "SVCB", 65: "HTTPS", 256: "URI", 257: "CAA"}[n]; kind != "" {
		return kind
	}
	return "TYPE" + strconv.FormatUint(n, 10)
}

func ownerIdentity(name string) string { return strings.ToLower(strings.TrimSuffix(name, ".")) + "." }

func (s *Service) rrsetVersion(binding string, set RRset) (string, error) {
	set.ZoneName = ""
	set.Name, set.Type = ownerIdentity(set.Name), typeIdentity(set.Type)
	// Presentation order is not member identity. Retain duplicates, flags
	// and options. JSON marshaling sorts option keys.
	members := make([]json.RawMessage, len(set.Records))
	for i, r := range set.Records {
		b, err := json.Marshal(r)
		if err != nil {
			return "", ErrZoneMalformed
		}
		members[i] = b
	}
	slices.SortFunc(members, func(a, b json.RawMessage) int { return bytes.Compare(a, b) })
	set.Records = nil
	if len(set.Comments) == 0 {
		set.Comments = nil
	}
	return s.version(binding, "rrset", []any{set, members})
}

func (s *Service) recordVersion(binding string, record connector.IndividualRecord) (string, error) {
	record.Name, record.Type = ownerIdentity(record.Name), typeIdentity(record.Type)
	if len(record.Comments) == 0 {
		record.Comments = nil
	}
	return s.version(binding, "record", record)
}

func (s *Service) editable(zone Zone) (EditableZone, error) {
	out := EditableZone{Zone: zone}
	if zone.EditPending {
		return out, nil
	}
	for _, set := range zone.RRsets {
		v, err := s.rrsetVersion(zone.ZoneContext, set)
		if err != nil {
			return EditableZone{}, err
		}
		out.RRsetVersions = append(out.RRsetVersions, v)
	}
	for _, record := range zone.Records {
		v, err := s.recordVersion(zone.ZoneContext, record)
		if err != nil {
			return EditableZone{}, err
		}
		out.RecordVersions = append(out.RecordVersions, v)
	}
	return out, nil
}

func condition(expected string, creation bool) error {
	if expected == "" {
		return ErrVersionRequired
	}
	value, create := strings.CutPrefix(expected, "create.")
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if create != creation || err != nil || len(decoded) != 32 || len(value) != 43 {
		return ErrZoneInput
	}
	return nil
}

func comparisonError(err error) error {
	if errors.Is(err, connector.ErrNotFound) {
		return ErrVersionMismatch
	}
	return mapReaderError(err)
}

func (s *execution) checkRecord(ctx context.Context, client connector.IndividualRecordOperations, id string) error {
	if err := condition(s.expected, id == ""); err != nil {
		return err
	}
	if id == "" {
		if s.expected != "create."+s.target.Binding {
			return ErrVersionMismatch
		}
		return nil
	}
	record, err := client.GetRecord(ctx, s.zoneID, id)
	if err != nil {
		return comparisonError(err)
	}
	if record.ID != id {
		return ErrZoneMalformed
	}
	current, err := s.recordVersion(s.target.Binding, record)
	if err != nil {
		return err
	}
	if current != s.expected {
		return ErrVersionMismatch
	}
	return nil
}

func sameSet(set RRset, name, kind string) bool {
	return ownerIdentity(set.Name) == ownerIdentity(name) && typeIdentity(set.Type) == typeIdentity(kind)
}

func (s *execution) checkSetVersion(set RRset) error {
	version, err := s.rrsetVersion(s.target.Binding, set)
	if err != nil {
		return err
	}
	if version != s.expected {
		return ErrVersionMismatch
	}
	return nil
}

func (s *execution) checkSet(ctx context.Context, client connector.ZoneReader, name, kind string, create bool, patch *MemberPatch) (RRsetReplaceInput, error) {
	var empty RRsetReplaceInput
	if err := condition(s.expected, create); err != nil {
		return empty, err
	}
	if create {
		if patch != nil {
			return empty, ErrZoneInput
		}
		if s.expected != "create."+s.target.Binding {
			return empty, ErrVersionMismatch
		}
		// A filtered not-found can also mean a missing zone. Only a complete
		// inventory positively establishes absence on the current interface.
		zone, err := client.GetZone(ctx, s.zoneID)
		if err != nil {
			return empty, comparisonError(err)
		}
		if zone.ID != s.zoneID || zone.RRsets == nil || zone.RecordInventoryIncomplete || zone.Capabilities == nil || zone.Capabilities.RecordModel != connector.RecordModelRRsets {
			return empty, ErrZoneMalformed
		}
		s.cacheApex = zone.CacheApex
		caps := zone.Capabilities
		if kind == "SOA" && !caps.EditSOA || kind != "SOA" && !caps.WriteRRsets {
			// A readable zone can omit writes when capability discovery fails.
			// Only metadata distinguishes that failure from a read-only zone.
			metadata, err := client.GetZoneMetadata(ctx, s.zoneID)
			if err != nil {
				return empty, comparisonError(err)
			}
			return empty, unavailableZoneMutation(metadata)
		}
		if kind != "SOA" && !slices.Contains(CreatableRecordTypes(caps.RecordTypes, caps.ManagedRecordTypes), kind) {
			return empty, ErrZoneUnsupported
		}
		for _, set := range zone.RRsets {
			if sameSet(set, name, kind) {
				return empty, ErrVersionMismatch
			}
		}
		return empty, nil
	}
	if patch != nil {
		if err := s.checkSetVersion(patch.Base); err != nil {
			return empty, err
		}
	}
	current, err := client.GetRRset(ctx, s.zoneID, name, kind)
	if err != nil {
		return empty, comparisonError(err)
	}
	if !sameSet(current, name, kind) || current.ID != "" {
		return empty, ErrZoneMalformed
	}
	s.cacheApex, current.ZoneName = current.ZoneName, ""
	if patch != nil {
		return patch.merge(current)
	}
	return empty, s.checkSetVersion(current)
}
