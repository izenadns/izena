package dns

import (
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxRRsetNameLength          = 255
	maxRRsetTypeLength          = 64
	maxRRsetRecords             = 10000
	maxRRsetRecordContentLength = 65535
	maxRRsetComments            = 10000
	maxRRsetCommentContent      = 65535
	maxRRsetCommentAccount      = 255
	maxRRsetTTL                 = int64(2147483647)
)

// RRsetReplaceInput is the complete RRset a caller wants the provider to own.
// The application never stores this state locally; it is validated and sent
// to the authoritative server as one replacement operation.
type RRsetReplaceInput struct {
	Name         string
	Type         string
	TTL          int64
	AutomaticTTL bool
	Records      []Record
	Comments     []Comment
}

func validateRRsetReplaceInput(input RRsetReplaceInput) (RRsetReplaceInput, error) {
	name, rrType, err := canonicalRRsetIdentity(input.Name, input.Type)
	if err != nil {
		return RRsetReplaceInput{}, err
	}
	if input.TTL < 0 || input.TTL > maxRRsetTTL || input.AutomaticTTL && input.TTL != 0 {
		return RRsetReplaceInput{}, ErrZoneInput
	}
	if len(input.Records) == 0 || len(input.Records) > maxRRsetRecords || len(input.Comments) > maxRRsetComments {
		return RRsetReplaceInput{}, ErrZoneInput
	}
	if rrType == "CNAME" && len(input.Records) > 1 {
		return RRsetReplaceInput{}, ErrZoneInput
	}

	for _, record := range input.Records {
		if err := validateRRsetRecord(rrType, record.Content); err != nil {
			return RRsetReplaceInput{}, err
		}
	}
	for _, comment := range input.Comments {
		if err := validateRRsetComment(comment); err != nil {
			return RRsetReplaceInput{}, err
		}
	}
	input.Name, input.Type = name, rrType
	return input, nil
}

func canonicalRRsetIdentity(name, rrType string) (string, string, error) {
	name, err := canonicalRRsetName(name)
	if err != nil {
		return "", "", err
	}
	rrType = strings.ToUpper(strings.TrimSpace(rrType))
	if rrType == "" || len(rrType) > maxRRsetTypeLength {
		return "", "", ErrZoneInput
	}
	for index, char := range rrType {
		if (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '-' {
			return "", "", ErrZoneInput
		}
		if index == 0 && (char < 'A' || char > 'Z') {
			return "", "", ErrZoneInput
		}
	}
	return name, rrType, nil
}

func canonicalRRsetName(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", ErrZoneInput
	}
	if !strings.HasSuffix(value, ".") {
		value += "."
	}
	if !validRRsetName(value) {
		return "", ErrZoneInput
	}
	return value, nil
}

func validRRsetName(value string) bool {
	if value == "." {
		return true
	}
	if value == "" || !utf8.ValidString(value) || strings.ContainsAny(value, "\x00\r\n/\\?#") {
		return false
	}
	trimmed := strings.TrimSuffix(value, ".")
	if strings.HasSuffix(trimmed, ".") {
		return false
	}
	labels := strings.Split(trimmed, ".")
	if len(value) > maxRRsetNameLength {
		return false
	}
	for index, label := range labels {
		if !validRRsetLabel(label, index == 0) {
			return false
		}
	}
	return true
}

func validRRsetLabel(label string, first bool) bool {
	if label == "" || len(label) > 63 || strings.TrimSpace(label) != label || strings.ContainsAny(label, " \t\r\n") {
		return false
	}
	if label == "*" {
		return first
	}
	return !strings.ContainsRune(label, '*')
}

func validateRRsetRecord(rrType, content string) error {
	if content == "" || len(content) > maxRRsetRecordContentLength || !utf8.ValidString(content) || strings.ContainsRune(content, '\x00') {
		return ErrZoneInput
	}
	switch rrType {
	case "A":
		address, err := netip.ParseAddr(content)
		if err != nil || !address.Is4() {
			return ErrZoneInput
		}
	case "AAAA":
		address, err := netip.ParseAddr(content)
		if err != nil || !address.Is6() {
			return ErrZoneInput
		}
	case "CNAME", "NS", "PTR":
		if !validRRsetName(content) {
			return ErrZoneInput
		}
	case "MX":
		parts := strings.Fields(content)
		if len(parts) != 2 || !validRRsetUint(parts[0], 65535) || !validRRsetName(parts[1]) {
			return ErrZoneInput
		}
	case "SRV":
		parts := strings.Fields(content)
		if len(parts) != 4 || !validRRsetUint(parts[0], 65535) || !validRRsetUint(parts[1], 65535) || !validRRsetUint(parts[2], 65535) || !validRRsetName(parts[3]) {
			return ErrZoneInput
		}
	case "CAA":
		parts := strings.Fields(content)
		if len(parts) < 3 || !validRRsetUint(parts[0], 255) {
			return ErrZoneInput
		}
	}
	return nil
}

func validRRsetUint(value string, max uint64) bool {
	parsed, err := strconv.ParseUint(value, 10, 16)
	return err == nil && parsed <= max
}

func validateRRsetComment(comment Comment) error {
	if len(comment.Content) > maxRRsetCommentContent || !utf8.ValidString(comment.Content) || strings.ContainsRune(comment.Content, '\x00') {
		return ErrZoneInput
	}
	if len(comment.Account) > maxRRsetCommentAccount || !utf8.ValidString(comment.Account) || strings.ContainsRune(comment.Account, '\x00') {
		return ErrZoneInput
	}
	if !comment.ModifiedAt.IsZero() && comment.ModifiedAt.Before(time.Unix(0, 0).UTC()) {
		return ErrZoneInput
	}
	return nil
}
