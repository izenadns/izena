//go:build integration

package main

import "testing"

var replicaProduct = replicaFixture{
	loader:  func(t *testing.T) resourceLoader { return dnsResources(fixtureConnectors(t)) },
	prepare: prepareDNSReplica,
}
