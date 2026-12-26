package connection

import "net/url"

type Location struct {
	Engine      Engine
	PostgresURL *url.URL
	Directory   string
}

// The application, Dex and OpenFGA must agree on every accepted scheme.
var schemes = map[string]func(*url.URL, string) (Location, error){
	"postgres": postgresLocation, "postgresql": postgresLocation,
	"file": sqliteLocation,
}
