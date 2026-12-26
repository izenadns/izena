package db

import (
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db/connection"
)

func (p *Pool) configure(location connection.Location, cfg config.DatabaseConfig) error {
	if location.Engine == connection.SQLite {
		p.databaseDriver = &sqliteDriver{directory: location.Directory}
	} else if err := p.configurePostgres(location, cfg); err != nil {
		return err
	}
	p.configureResources(cfg.MaxConns)
	return nil
}

var localUniqueConstraint = sqliteUniqueConstraint
