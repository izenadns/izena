package main

import (
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/census"
	connectorhost "github.com/izenadns/izena/internal/connector"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dns"
	"github.com/izenadns/izena/internal/server"
)

var loadResources = dnsResources(connectorhost.Bundled)

type resourceHandlers struct {
	Directory *census.DirectoryService
	Servers   *server.Service
	Zones     *dns.Service
}

var resources = resourceRoutes{
	parentKind: db.ServerKind, parentParameter: "server_id", itemParameter: "zone_id",
	mutations: dnsMutations, operationDetails: dnsOperationDetails, requestDetails: dnsRequestDetails,
	completeAudit: completeDNSAudit, failureCode: dnsFailureCode,
	validationProblem: dnsValidationProblem, serviceProblem: providerProblem,
}

func (h resourceHandlers) inventory(summary census.InventorySummary) (api.EnvironmentInventory, error) {
	if len(summary.Servers) > 0 && h.Servers == nil {
		return api.EnvironmentInventory{}, census.ErrUnavailable
	}
	return dnsCensus(summary, h.Servers.ProviderName), nil
}
