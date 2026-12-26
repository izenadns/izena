package main

import (
	"context"
	"errors"

	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/server"
)

func (h apiHandler) ListEnvironmentZones(ctx context.Context, r api.ListEnvironmentZonesRequestObject) (api.ListEnvironmentZonesResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	q := census.DirectoryQuery{}
	if r.Params.Search != nil {
		q.Search = *r.Params.Search
	}
	if r.Params.Kind != nil {
		q.Kind = *r.Params.Kind
	}
	if r.Params.ServerId != nil {
		q.ServerID = *r.Params.ServerId
	}
	if r.Params.Cursor != nil {
		q.Cursor = *r.Params.Cursor
	}
	if r.Params.Limit != nil {
		q.Limit = *r.Params.Limit
	}
	page, err := h.census.Directory(ctx, actor, r.EnvironmentId, q)
	if errors.Is(err, census.ErrDirectoryChanged) {
		return nil, problemError(409, "zone_traversal_changed", "The directory changed. Restart at the first page.")
	}
	if err != nil {
		return nil, environmentCensusError(err)
	}
	response := api.ListEnvironmentZones200JSONResponse{
		Items: make([]api.ZoneDirectoryRow, 0, len(page.Rows)), Kinds: append([]string{}, page.Kinds...),
		Revision: page.Revision, Complete: page.Complete, ExpiresAt: page.ExpiresAt,
		RefreshPending: page.RefreshPending, RefreshFailed: page.RefreshFailed, NextCursor: optionalStringPointer(page.Next),
	}
	for _, item := range page.Rows {
		row := api.ZoneDirectoryRow{Unresolved: item.Unresolved}
		if item.MoreCopies {
			row.MoreCopies = new(true)
		}
		for _, c := range item.Copies {
			zone := api.Zone{Id: c.ZoneID, Name: c.Name, Kind: c.Kind, Serial: c.Serial, Rrsets: []api.RRset{}, ObservedCounts: zoneCountsResponse(c.Counts)}
			switch c.DNSSEC {
			case server.DNSSECDeferred:
				zone.DnssecDeferred = new(true)
			case server.DNSSECUnavailable:
				zone.DnssecUnavailable = new(true)
			case server.DNSSECSigned, server.DNSSECUnsigned:
				zone.Dnssec = new(c.DNSSEC == server.DNSSECSigned)
			}
			entry := api.ZoneCopy{ServerId: c.ServerID, Zone: zone, View: optionalStringPointer(c.View)}
			if role := api.ZoneCopyTransferRole(c.TransferRole); role.Valid() {
				entry.TransferRole = &role
			}
			if len(c.Suppliers) > 0 {
				sources := make([]api.ZoneGrantTarget, 0, len(c.Suppliers))
				for _, source := range c.Suppliers {
					sources = append(sources, api.ZoneGrantTarget{ServerId: source.ServerID, ZoneId: source.ZoneID})
				}
				entry.Suppliers = &sources
			}
			row.Copies = append(row.Copies, entry)
		}
		response.Items = append(response.Items, row)
	}
	return response, nil
}

func (h apiHandler) RefreshEnvironmentZones(ctx context.Context, r api.RefreshEnvironmentZonesRequestObject) (api.RefreshEnvironmentZonesResponseObject, error) {
	actor, _ := requestPrincipal(ctx)
	if err := h.census.RefreshDirectory(ctx, actor, r.EnvironmentId); err != nil {
		return nil, environmentCensusError(err)
	}
	return api.RefreshEnvironmentZones202Response{}, nil
}

func zoneCountsResponse(counts *server.ObservedZoneCounts) *api.ObservedZoneCounts {
	if counts == nil {
		return nil
	}
	return &api.ObservedZoneCounts{ObservedAt: counts.ObservedAt, ExpiresAt: counts.ExpiresAt(), RecordCount: counts.RecordCount(), RrsetCount: counts.RRsetCount()}
}
