package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
	"github.com/izenadns/izena/api"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/observability"
)

type validatedRouteKey struct{}

func loadOpenAPIContract() *openapi3.T {
	spec, err := openapi3.NewLoader().LoadFromData(api.Spec())
	if err != nil {
		panic(fmt.Sprintf("load OpenAPI contract: %v", err))
	}
	return spec
}

func openAPIValidationMiddlewareWithSpec(next http.Handler, spec *openapi3.T) http.Handler {
	router, err := gorillamux.NewRouter(spec)
	if err != nil {
		panic(fmt.Sprintf("route OpenAPI contract: %v", err))
	}
	options := &openapi3filter.Options{
		// Strict handlers authenticate only after request validation succeeds.
		AuthenticationFunc: openapi3filter.NoopAuthenticationFunc,
		KeepValidatedValue: true,
	}
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/api/v1" && !strings.HasPrefix(request.URL.Path, "/api/v1/") {
			next.ServeHTTP(writer, request)
			return
		}
		route, params, err := router.FindRoute(request)
		if err != nil {
			httpserver.WriteError(writer, request, problemError(http.StatusNotFound, "invalid_request", "Invalid request"))
			return
		}
		ctx := request.Context()
		// Requests rejected below never reach chi, which records the same
		// template for the requests it routes.
		observability.RequestStateFromContext(ctx).SetRoute("/api/v1" + route.Path)
		setRequestOperation(ctx, route, params)
		input := &openapi3filter.RequestValidationInput{Request: request, PathParams: params, Route: route, Options: options}
		if err := openapi3filter.ValidateRequest(ctx, input); err != nil {
			status := http.StatusInternalServerError
			var tooLarge *http.MaxBytesError
			var requestErr *openapi3filter.RequestError
			var securityErr *openapi3filter.SecurityRequirementsError
			switch {
			case route.Operation.OperationID == "patchRRsetMembers" && errors.As(err, &tooLarge):
				httpserver.WriteError(writer, request, problemError(413, "rrset_patch_too_large", "The original RRset and changes exceed the request size limit."))
				return
			case errors.As(err, &tooLarge):
				status = http.StatusRequestEntityTooLarge
			case errors.As(err, &requestErr):
				if requestErr.Parameter != nil && requestErr.Parameter.Name == "Izena-Expected-Version" && request.Header.Get("Izena-Expected-Version") == "" {
					httpserver.WriteError(writer, request, problemError(428, "dns_version_required", "Supply the original DNS record version or creation condition"))
					return
				}
				status = http.StatusBadRequest
			case errors.As(err, &securityErr):
				status = http.StatusUnauthorized
			}
			httpserver.WriteError(writer, request, problemError(status, "invalid_request", "Invalid request"))
			return
		}
		next.ServeHTTP(writer, request.WithContext(context.WithValue(ctx, validatedRouteKey{}, route)))
	})
}

func routeSecurity(route *routers.Route) openapi3.SecurityRequirements {
	if requirements := route.Operation.Security; requirements != nil {
		return *requirements
	}
	return route.Spec.Security
}
