package main

import (
	"time"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/census"
)

func dnsCensus(summary census.InventorySummary, providerName func(string) string) api.EnvironmentInventory {
	servers := make([]api.EnvironmentCensusServer, 0, len(summary.Servers))
	for _, item := range summary.Servers {
		var recordModel *api.EnvironmentCensusServerRecordModel
		if candidate := api.EnvironmentCensusServerRecordModel(item.RecordModel); candidate.Valid() {
			recordModel = &candidate
		}
		testStatus := api.EnvironmentCensusServerTestStatus(item.TestStatus)
		if !testStatus.Valid() {
			testStatus = api.EnvironmentCensusServerTestStatusUnknown
		}
		state := api.EnvironmentCensusServerInventoryState(item.InventoryState)
		var observed *time.Time
		if !item.ObservedAt.IsZero() {
			observed = &item.ObservedAt
		}
		servers = append(servers, api.EnvironmentCensusServer{
			Degraded: &item.Degraded, InventoryState: &state, ObservedAt: observed, RefreshFailed: &item.RefreshFailed,
			Id:           openapi_types.UUID(item.ID),
			Name:         item.Name,
			Provider:     item.Provider,
			ProviderName: providerName(item.Provider),
			TestStatus:   testStatus,
			TestCode:     optionalStringPointer(item.TestCode),
			ZonesRead:    item.ZonesRead,
			Incomplete:   item.Incomplete,
			ZoneCount:    item.ZoneCount,
			RecordCount:  item.RecordCount,
			RecordModel:  recordModel,
		})
	}

	byType := make([]api.EnvironmentCensusRecordType, 0, len(summary.Records.ByType))
	for _, item := range summary.Records.ByType {
		byType = append(byType, api.EnvironmentCensusRecordType{Type: item.Key, Count: item.Count})
	}

	models := make([]api.EnvironmentCensusRecordsModels, 0, len(summary.Records.Models))
	for _, rawModel := range summary.Records.Models {
		if model := api.EnvironmentCensusRecordsModels(rawModel); model.Valid() {
			models = append(models, model)
		}
	}

	return api.EnvironmentInventory{
		ExpiresAt: summary.ExpiresAt, CollectedAt: summary.CollectedAt,
		RefreshPending: summary.RefreshPending,
		Servers:        servers,
		Zones: api.EnvironmentCensusZones{
			Complete: summary.Zones.Complete,
			Dnssec: api.EnvironmentCensusDNSSEC{
				Signed:   summary.Zones.DNSSEC.Signed,
				Unsigned: summary.Zones.DNSSEC.Unsigned,
				Unknown:  summary.Zones.DNSSEC.Unknown,
			},
			ByProvider: censusCounts(summary.Zones.ByProvider),
			ByKind:     censusCounts(summary.Zones.ByKind),
		},
		Records: api.EnvironmentCensusRecords{
			Complete: summary.Records.Complete,
			Models:   models,
			ByType:   byType,
		},
	}
}
