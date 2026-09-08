package pdns

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

// ZoneReader is the read-only PowerDNS boundary used by the application. It
// returns project-owned values rather than exposing upstream wire types.
type ZoneReader interface {
	GetDNSSEC(context.Context, string) (DNSSEC, error)
	ListZones(context.Context) ([]Zone, error)
	GetZone(context.Context, string) (Zone, error)
	GetRRset(context.Context, string, string, string) (RRset, error)
}

type ZoneMetadata struct {
	ID     string
	Name   string
	Kind   string
	Serial *int64
}

type Zone struct {
	ID     string
	Name   string
	Kind   string
	Serial *int64
	RRsets []RRset
	// DNSSEC is populated when PowerDNS includes the optional zone DNSSEC
	// field. It describes signing configuration, not key/signature validity.
	DNSSEC *bool
}

type RRset struct {
	Name     string
	Type     string
	TTL      int64
	Records  []Record
	Comments []Comment
}

type Record struct {
	Content  string
	Disabled bool
}

type Comment struct {
	Content    string
	Account    string
	ModifiedAt time.Time
}

type zoneWire struct {
	zoneMetadataWire
	RRsets *[]rrsetWire `json:"rrsets"`
	DNSSEC *bool        `json:"dnssec"`
}

type zoneMetadataWire struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Serial *int64 `json:"serial"`
}

type rrsetWire struct {
	Name     string         `json:"name"`
	Type     string         `json:"type"`
	TTL      int64          `json:"ttl"`
	Records  *[]recordWire  `json:"records"`
	Comments *[]commentWire `json:"comments"`
}

type recordWire struct {
	Content  string `json:"content"`
	Disabled bool   `json:"disabled"`
}

type commentWire struct {
	Content    string `json:"content"`
	Account    string `json:"account"`
	ModifiedAt *int64 `json:"modified_at"`
}

func (c *Client) ListZones(ctx context.Context) ([]Zone, error) {
	response, err := c.Do(ctx, http.MethodGet, []string{"zones"}, nil)
	if err != nil {
		return nil, err
	}
	var wire []zoneWire
	if err := json.Unmarshal(response.Body, &wire); err != nil || wire == nil {
		return nil, malformedZone(response.StatusCode, "malformed_zone_list")
	}
	result := make([]Zone, 0, len(wire))
	for _, item := range wire {
		zone, err := decodeZone(item, response.StatusCode, "", false)
		if err != nil {
			return nil, err
		}
		result = append(result, zone)
	}
	return result, nil
}

func (c *Client) GetZone(ctx context.Context, id string) (Zone, error) {
	if err := validateZoneID(id); err != nil {
		return Zone{}, err
	}
	response, err := c.doWithQueryLimit(ctx, http.MethodGet, []string{"zones", id}, nil, nil, maxLargeResponseBytes)
	if err != nil {
		return Zone{}, err
	}
	var wire zoneWire
	if err := json.Unmarshal(response.Body, &wire); err != nil {
		return Zone{}, malformedZone(response.StatusCode, "malformed_zone")
	}
	return decodeZone(wire, response.StatusCode, id, true)
}

func (c *Client) GetZoneMetadata(ctx context.Context, id string) (ZoneMetadata, error) {
	if err := validateZoneID(id); err != nil {
		return ZoneMetadata{}, err
	}
	query := url.Values{}
	query.Set("rrsets", "false")
	response, err := c.doWithQueryLimit(ctx, http.MethodGet, []string{"zones", id}, query, nil, maxResponseBytes)
	if err != nil {
		return ZoneMetadata{}, err
	}
	var wire zoneMetadataWire
	if err := json.Unmarshal(response.Body, &wire); err != nil {
		return ZoneMetadata{}, malformedZone(response.StatusCode, "malformed_zone_metadata")
	}
	return decodeZoneMetadata(wire, response.StatusCode, id)
}

func decodeZoneMetadata(wire zoneMetadataWire, status int, expectedID string) (ZoneMetadata, error) {
	if !validText(wire.ID, 255) || (expectedID != "" && wire.ID != expectedID) {
		return ZoneMetadata{}, malformedZone(status, "invalid_zone_id")
	}
	if !validText(wire.Name, 255) {
		return ZoneMetadata{}, malformedZone(status, "invalid_zone_name")
	}
	kind := normalizeZoneKind(wire.Kind)
	if kind == "" {
		if strings.TrimSpace(wire.Kind) == "" {
			return ZoneMetadata{}, malformedZone(status, "missing_zone_kind")
		}
		return ZoneMetadata{}, &Error{Kind: ErrUnsupported, StatusCode: status, Code: "unsupported_zone_kind"}
	}
	if wire.Serial != nil && *wire.Serial < 0 {
		return ZoneMetadata{}, malformedZone(status, "invalid_zone_serial")
	}
	return ZoneMetadata{ID: wire.ID, Name: wire.Name, Kind: kind, Serial: wire.Serial}, nil
}

var _ ZoneReader = (*Client)(nil)

func (c *Client) GetRRset(ctx context.Context, zoneID, name, rrType string) (RRset, error) {
	if err := validateZoneID(zoneID); err != nil {
		return RRset{}, err
	}
	if !validText(name, 255) || !validText(rrType, 64) {
		return RRset{}, &Error{Kind: ErrValidation, Code: "invalid_rrset_identity"}
	}
	query := url.Values{}
	query.Set("rrset_name", name)
	query.Set("rrset_type", rrType)
	response, err := c.doWithQueryLimit(ctx, http.MethodGet, []string{"zones", zoneID}, query, nil, maxLargeResponseBytes)
	if err != nil {
		return RRset{}, err
	}
	var wire zoneWire
	if err := json.Unmarshal(response.Body, &wire); err != nil {
		return RRset{}, malformedZone(response.StatusCode, "malformed_rrset")
	}
	zone, err := decodeZone(wire, response.StatusCode, zoneID, true)
	if err != nil {
		return RRset{}, err
	}
	if len(zone.RRsets) > 1 {
		return RRset{}, malformedZone(response.StatusCode, "multiple_filtered_rrsets")
	}
	// PowerDNS applies the type filter numerically and returns its canonical
	// spelling, so TYPE1 can be returned as A.
	if len(zone.RRsets) == 1 && strings.EqualFold(zone.RRsets[0].Name, name) {
		return zone.RRsets[0], nil
	}
	return RRset{}, &Error{Kind: ErrNotFound, StatusCode: http.StatusNotFound, Code: "rrset_not_found"}
}

func decodeZone(wire zoneWire, status int, expectedID string, requireRRsets bool) (Zone, error) {
	metadata, err := decodeZoneMetadata(wire.zoneMetadataWire, status, expectedID)
	if err != nil {
		return Zone{}, err
	}
	if wire.RRsets == nil && requireRRsets {
		return Zone{}, malformedZone(status, "missing_rrsets")
	}
	rrsets := make([]RRset, 0)
	if wire.RRsets != nil {
		rrsets = make([]RRset, 0, len(*wire.RRsets))
		for _, value := range *wire.RRsets {
			mapped, err := decodeRRset(value, status)
			if err != nil {
				return Zone{}, err
			}
			rrsets = append(rrsets, mapped)
		}
	}
	return Zone{ID: metadata.ID, Name: metadata.Name, Kind: metadata.Kind, Serial: metadata.Serial, RRsets: rrsets, DNSSEC: wire.DNSSEC}, nil
}

func decodeRRset(wire rrsetWire, status int) (RRset, error) {
	if !validText(wire.Name, 255) || !validText(wire.Type, 64) {
		return RRset{}, malformedZone(status, "invalid_rrset_identity")
	}
	if wire.TTL < 0 || wire.TTL > 2147483647 || wire.Records == nil || wire.Comments == nil {
		return RRset{}, malformedZone(status, "invalid_rrset_fields")
	}
	if len(*wire.Records) > 10000 || len(*wire.Comments) > 10000 {
		return RRset{}, malformedZone(status, "too_many_rrset_values")
	}
	records := make([]Record, 0, len(*wire.Records))
	for _, record := range *wire.Records {
		if !validText(record.Content, 65535) {
			return RRset{}, malformedZone(status, "invalid_record_content")
		}
		records = append(records, Record(record))
	}
	comments := make([]Comment, 0, len(*wire.Comments))
	for _, comment := range *wire.Comments {
		if !validCommentText(comment.Content, 65535) || !validCommentText(comment.Account, 255) || comment.ModifiedAt == nil {
			return RRset{}, malformedZone(status, "invalid_comment")
		}
		comments = append(comments, Comment{Content: comment.Content, Account: comment.Account, ModifiedAt: time.Unix(*comment.ModifiedAt, 0).UTC()})
	}
	return RRset{Name: wire.Name, Type: wire.Type, TTL: wire.TTL, Records: records, Comments: comments}, nil
}

func normalizeZoneKind(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "native":
		return "native"
	case "primary", "master":
		return "primary"
	case "secondary", "slave":
		return "secondary"
	default:
		return ""
	}
}

func validateZoneID(value string) error {
	if !validText(value, 255) || strings.ContainsAny(value, "/\\?#\r\n") {
		return &Error{Kind: ErrValidation, Code: "invalid_zone_id"}
	}
	return nil
}

func validText(value string, max int) bool {
	if strings.TrimSpace(value) == "" || !utf8.ValidString(value) || strings.ContainsAny(value, "\x00\r\n") {
		return false
	}
	return utf8.RuneCountInString(value) <= max
}

// Comments are presentation text, and PowerDNS accepts embedded line breaks.
// Keep the DNS identity validator strict without making valid comments unreadable.
func validCommentText(value string, maxBytes int) bool {
	return utf8.ValidString(value) && len(value) <= maxBytes && !strings.ContainsRune(value, '\x00')
}

func malformedZone(status int, code string) error {
	return &Error{Kind: ErrMalformed, StatusCode: status, Code: code}
}
