package main

import (
	"context"
	"errors"

	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/buildinfo"
	"github.com/izenadns/izena/internal/httpserver"
)

func (apiHandler) GetSystemVersion(_ context.Context, _ api.GetSystemVersionRequestObject) (api.GetSystemVersionResponseObject, error) {
	info := buildinfo.Current()
	return api.GetSystemVersion200JSONResponse{
		Version:   info.Version,
		Commit:    info.Commit,
		BuildDate: info.BuildDate,
	}, nil
}

func (h apiHandler) GetSystemCapabilities(ctx context.Context, _ api.GetSystemCapabilitiesRequestObject) (api.GetSystemCapabilitiesResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, httpserver.ErrAuthenticationRequired
	}
	err := h.authorizer.RequireGlobalAdministrator(ctx, principal)
	if err != nil && !errors.Is(err, authz.ErrForbidden) {
		return nil, err
	}
	return api.GetSystemCapabilities200JSONResponse{IsSystemAdmin: err == nil}, nil
}
