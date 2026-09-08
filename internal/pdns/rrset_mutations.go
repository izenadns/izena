package pdns

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
)

type RRsetReplaceInput struct {
	Name     string
	Type     string
	TTL      int64
	Records  []Record
	Comments []Comment
}

type rrsetPatchWire struct {
	Name       string                `json:"name"`
	Type       string                `json:"type"`
	TTL        int64                 `json:"ttl"`
	ChangeType string                `json:"changetype"`
	Records    []recordWire          `json:"records"`
	Comments   []commentMutationWire `json:"comments"`
}

type commentMutationWire struct {
	Content    string `json:"content"`
	Account    string `json:"account,omitempty"`
	ModifiedAt *int64 `json:"modified_at,omitempty"`
}

type zoneRRsetPatchWire struct {
	RRsets []rrsetPatchWire `json:"rrsets"`
}

type rrsetDeleteWire struct {
	Name       string                `json:"name"`
	Type       string                `json:"type"`
	ChangeType string                `json:"changetype"`
	Comments   []commentMutationWire `json:"comments"`
}

type zoneRRsetDeleteWire struct {
	RRsets []rrsetDeleteWire `json:"rrsets"`
}

func (c *Client) ReplaceRRset(ctx context.Context, zoneID string, input RRsetReplaceInput) error {
	if err := validateZoneID(zoneID); err != nil {
		return err
	}
	body, _ := json.Marshal(zoneRRsetPatchWire{RRsets: []rrsetPatchWire{{
		Name: input.Name, Type: input.Type, TTL: input.TTL, ChangeType: "REPLACE",
		Records: encodeMutationRecords(input.Records), Comments: encodeMutationComments(input.Comments),
	}}})
	_, err := c.Do(ctx, http.MethodPatch, []string{"zones", zoneID}, body)
	return err
}

func (c *Client) DeleteRRset(ctx context.Context, zoneID, name, rrType string) error {
	if err := validateZoneID(zoneID); err != nil {
		return err
	}
	if strings.TrimSpace(name) == "" || strings.TrimSpace(rrType) == "" {
		return &Error{Kind: ErrValidation, Code: "invalid_rrset_identity"}
	}
	body, _ := json.Marshal(zoneRRsetDeleteWire{RRsets: []rrsetDeleteWire{{
		Name: name, Type: rrType, ChangeType: "DELETE", Comments: []commentMutationWire{},
	}}})
	_, err := c.Do(ctx, http.MethodPatch, []string{"zones", zoneID}, body)
	return err
}

func encodeMutationRecords(records []Record) []recordWire {
	result := make([]recordWire, len(records))
	for index, record := range records {
		result[index] = recordWire(record)
	}
	return result
}

func encodeMutationComments(comments []Comment) []commentMutationWire {
	result := make([]commentMutationWire, len(comments))
	for index, comment := range comments {
		result[index] = commentMutationWire{Content: comment.Content, Account: comment.Account}
		if !comment.ModifiedAt.IsZero() {
			modifiedAt := comment.ModifiedAt.Unix()
			result[index].ModifiedAt = &modifiedAt
		}
	}
	return result
}
