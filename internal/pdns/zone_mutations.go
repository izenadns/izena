package pdns

import (
	"context"
	"encoding/json"
	"net/http"
)

// ZoneMutator is the project-owned PowerDNS boundary for synchronous zone
// mutations. It embeds reads so callers can return current upstream state
// after a successful mutation without introducing a local DNS snapshot.
type ZoneMutator interface {
	ZoneReader
	GetZoneMetadata(context.Context, string) (ZoneMetadata, error)
	SetDNSSEC(context.Context, string, bool) error
	ReplaceRRset(context.Context, string, RRsetReplaceInput) error
	DeleteRRset(context.Context, string, string, string) error
	RectifyZone(context.Context, string) error
	NotifyZone(context.Context, string) error
	AxfrZone(context.Context, string) error
	CreateZone(context.Context, ZoneCreateInput) (Zone, error)
	UpdateZone(context.Context, string, ZoneUpdateInput) error
	DeleteZone(context.Context, string) error
}

type ZoneCreateInput struct {
	Name        string
	Kind        string
	Nameservers []string
	Masters     []string
}

type ZoneUpdateInput struct {
	Kind string
}

type zoneCreateWire struct {
	Name        string   `json:"name"`
	Kind        string   `json:"kind"`
	Nameservers []string `json:"nameservers,omitempty"`
	Masters     []string `json:"masters,omitempty"`
}

type zoneUpdateWire struct {
	Kind string `json:"kind"`
}

func (c *Client) CreateZone(ctx context.Context, input ZoneCreateInput) (Zone, error) {
	kind, err := upstreamZoneKind(input.Kind)
	if err != nil {
		return Zone{}, err
	}
	body, _ := json.Marshal(zoneCreateWire{Name: input.Name, Kind: kind, Nameservers: input.Nameservers, Masters: input.Masters})
	response, err := c.Do(ctx, http.MethodPost, []string{"zones"}, body)
	if err != nil {
		return Zone{}, err
	}
	var wire zoneWire
	if err := json.Unmarshal(response.Body, &wire); err != nil {
		return Zone{}, malformedZone(response.StatusCode, "malformed_created_zone")
	}
	return decodeZone(wire, response.StatusCode, "", true)
}

func (c *Client) UpdateZone(ctx context.Context, id string, input ZoneUpdateInput) error {
	if err := validateZoneID(id); err != nil {
		return err
	}
	kind, err := upstreamZoneKind(input.Kind)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(zoneUpdateWire{Kind: kind})
	_, err = c.Do(ctx, http.MethodPut, []string{"zones", id}, body)
	return err
}

func (c *Client) DeleteZone(ctx context.Context, id string) error {
	if err := validateZoneID(id); err != nil {
		return err
	}
	_, err := c.Do(ctx, http.MethodDelete, []string{"zones", id}, nil)
	return err
}

func upstreamZoneKind(value string) (string, error) {
	switch value {
	case "native":
		return "Native", nil
	case "primary":
		return "Master", nil
	case "secondary":
		return "Slave", nil
	default:
		return "", &Error{Kind: ErrValidation, Code: "invalid_zone_kind"}
	}
}

var _ ZoneMutator = (*Client)(nil)
