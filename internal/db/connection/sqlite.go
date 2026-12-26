package connection

import (
	"net/url"
	"path/filepath"
	"strings"
)

const SQLite Engine = 2

// A file URL names an absolute local directory. Driver options are not allowed.
func sqliteLocation(location *url.URL, raw string) (Location, error) {
	directory := filepath.FromSlash(location.Path)
	if location.Host != "" || location.User != nil || location.Opaque != "" ||
		location.ForceQuery || location.RawQuery != "" || strings.Contains(raw, "#") ||
		strings.ContainsRune(directory, 0) || !filepath.IsAbs(directory) {
		return Location{}, ErrInvalidURL
	}
	return Location{Engine: SQLite, Directory: filepath.Clean(directory)}, nil
}
