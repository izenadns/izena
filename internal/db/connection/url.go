// Package connection parses the database location shared by the application,
// Dex and OpenFGA. Each store owns its connection settings and schema.
package connection

import (
	"errors"
	"net/url"
	"strings"
)

var ErrInvalidURL = errors.New("invalid database URL")

type Engine uint8

const PostgreSQL Engine = 1

// ParseURL accepts only the configured database schemes. Parser errors may
// contain credentials and must never escape this boundary.
func ParseURL(raw string) (Location, error) {
	location, err := url.Parse(raw)
	if err != nil {
		return Location{}, ErrInvalidURL
	}
	parse := schemes[location.Scheme]
	if parse == nil {
		return Location{}, ErrInvalidURL
	}
	return parse(location, raw)
}

func postgresLocation(location *url.URL, raw string) (Location, error) {
	if location.Hostname() == "" || strings.Contains(location.Host, ",") || strings.HasSuffix(location.Host, ":") ||
		len(location.Path) < 2 || strings.Contains(location.Path[1:], "/") || strings.ContainsAny(raw, "# ") {
		return Location{}, ErrInvalidURL
	}
	// PostgreSQL treats '+' literally, unlike net/url's query decoder.
	location.RawQuery = strings.ReplaceAll(location.RawQuery, "+", "%2B")
	options, err := url.ParseQuery(location.RawQuery)
	if err != nil {
		return Location{}, ErrInvalidURL
	}
	// All three clients must use the same authority and database. Schema
	// and pool settings belong to the application.
	for key, values := range options {
		normalized := strings.ToLower(key)
		if strings.HasPrefix(normalized, "pool_") {
			return Location{}, ErrInvalidURL
		}
		switch normalized {
		case "host", "hostaddr", "port", "dbname", "database", "user", "password", "service", "search_path", "options", "ssl":
			return Location{}, ErrInvalidURL
		case "sslmode", "sslrootcert", "sslcert", "sslkey", "standard_conforming_strings":
			if key != normalized || len(values) != 1 || values[0] == "" {
				return Location{}, ErrInvalidURL
			}
		}
	}
	return Location{Engine: PostgreSQL, PostgresURL: location}, nil
}
