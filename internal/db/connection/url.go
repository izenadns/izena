package connection

import (
	"errors"
	"net/url"
	"path/filepath"
	"strings"
)

var ErrInvalidURL = errors.New("invalid database URL")

type Engine uint8

const (
	PostgreSQL Engine = iota + 1
	SQLite
)

type Location struct {
	Engine      Engine
	Directory   string
	PostgresURL *url.URL
}

// ParseURL accepts a PostgreSQL URL or an absolute local file URL naming the
// SQLite data directory. The file URL accepts no driver options.
func ParseURL(raw string) (Location, error) {
	location, err := url.Parse(raw)
	if err != nil {
		return Location{}, ErrInvalidURL
	}
	switch location.Scheme {
	case "postgres", "postgresql":
		return Location{Engine: PostgreSQL, PostgresURL: location}, nil
	case "file":
		directory := filepath.FromSlash(location.Path)
		if location.Host != "" || location.User != nil || location.Opaque != "" ||
			location.ForceQuery || location.RawQuery != "" || strings.Contains(raw, "#") ||
			strings.ContainsRune(directory, 0) || !filepath.IsAbs(directory) {
			return Location{}, ErrInvalidURL
		}
		return Location{Engine: SQLite, Directory: filepath.Clean(directory)}, nil
	default:
		return Location{}, ErrInvalidURL
	}
}
