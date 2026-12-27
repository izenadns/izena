package main

import (
	"context"
	"errors"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/census"
)

func (h apiHandler) GetEnvironmentCensus(ctx context.Context, request api.GetEnvironmentCensusRequestObject) (api.GetEnvironmentCensusResponseObject, error) {
	if h.census == nil {
		return nil, environmentCensusError(census.ErrUnavailable)
	}
	principal, _ := requestPrincipal(ctx)
	summary, err := h.census.Environment(ctx, principal, uuid.UUID(request.EnvironmentId))
	if err != nil {
		return nil, environmentCensusError(err)
	}
	inventory, err := h.inventory(summary.InventorySummary)
	if err != nil {
		return nil, environmentCensusError(err)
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

	return api.GetEnvironmentCensus200JSONResponse{Inventory: inventory, AuditActivity: auditActivity, AuditByResource: censusCounts(summary.AuditByResource)}, nil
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
