package authz

import "github.com/izenadns/izena/internal/db/connection"

var storageEngines = map[connection.Engine]storageEngine{
	connection.PostgreSQL: {open: (*Runtime).openPostgresStorage},
	connection.SQLite:     {open: (*Runtime).openSQLiteStorage, synchronousClose: true},
}
