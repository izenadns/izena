package main

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/census"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

func (h apiHandler) GetEnvironmentCensus(ctx context.Context, request api.GetEnvironmentCensusRequestObject) (api.GetEnvironmentCensusResponseObject, error) {
	if h.census == nil || h.servers == nil {
		return nil, environmentCensusError(census.ErrUnavailable)
	}
	principal, _ := requestPrincipal(ctx)
	summary, err := h.census.Environment(ctx, principal, uuid.UUID(request.EnvironmentId))
	if err != nil {
		return nil, environmentCensusError(err)
	}
	return api.GetEnvironmentCensus200JSONResponse(environmentCensusResponse(summary, h.servers.ProviderName)), nil
}

func environmentCensusResponse(summary census.EnvironmentSummary, providerName func(string) string) api.EnvironmentCensus {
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

	auditActivity := make([]api.EnvironmentCensusAuditDay, 0, len(summary.AuditActivity))
	for _, item := range summary.AuditActivity {
		auditActivity = append(auditActivity, api.EnvironmentCensusAuditDay{
			Day:       openapi_types.Date{Time: item.Day},
			Succeeded: item.Succeeded,
			Failed:    item.Failed,
			Started:   item.Started,
			Total:     item.Total,
		})
	}

	return api.EnvironmentCensus{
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
		AuditActivity:   auditActivity,
		AuditByResource: censusCounts(summary.AuditByResource),
	}
}

func censusCounts(items []census.BucketCount) []api.EnvironmentCensusCount {
	counts := make([]api.EnvironmentCensusCount, len(items))
	for i, item := range items {
		counts[i] = api.EnvironmentCensusCount{Key: item.Key, Count: item.Count}
	}
	return counts
}

func environmentCensusError(err error) error {
	switch {
	case errors.Is(err, session.ErrUnauthenticated), errors.Is(err, session.ErrSessionExpired):
		return err
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to view environment metrics")
	case errors.Is(err, authz.ErrNotFound):
		return problemError(404, "environment_not_found", "Environment not found")
	default:
		return problemError(503, "census_service_unavailable", "Environment metrics are temporarily unavailable")
	}
}
