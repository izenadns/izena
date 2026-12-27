package db

type resourceCatalog struct {
	resources   resourceSource
	dnsWriters  chan struct{}
	cacheWriter chan struct{}
}

func (p *Pool) configureResources(maxConns int) {
	p.resources = resourceSource{table: "servers", kind: ServerKind, auditColumn: "provider_id"}
	if p.engine != enginePostgres {
		return
	}
	// Leave room for completions outside the DNS write lock and bound cache contention.
	p.dnsWriters = make(chan struct{}, max(1, maxConns-1))
	p.cacheWriter = make(chan struct{}, min(4, max(1, maxConns/3)))
}
