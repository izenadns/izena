package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/izenadns/izena/api"
	"github.com/izenadns/izena/internal/httpserver"
	nethttpmiddleware "github.com/oapi-codegen/nethttp-middleware"
)

func loadOpenAPIContract() *openapi3.T {
	spec, err := openapi3.NewLoader().LoadFromData(api.Spec())
	if err != nil {
		panic(fmt.Sprintf("load OpenAPI contract: %v", err))
	}
	return spec
}

func openAPIValidationMiddlewareWithSpec(next http.Handler, spec *openapi3.T) http.Handler {
	return nethttpmiddleware.OapiRequestValidatorWithOptions(spec, &nethttpmiddleware.Options{
		DoNotValidateServers: true,
		Prefix:               "/api/v1",
		Options: openapi3filter.Options{
			// Authentication is owned by strictSessionMiddleware so cookie and
			// bearer precedence stays identical for generated and ungenerated
			// operations. The validator still enforces the declared security
			// schemes structurally without turning an unauthenticated request
			// into an early 401 before the session middleware can classify it.
			AuthenticationFunc: func(ctx context.Context, authentication *openapi3filter.AuthenticationInput) error {
				input := authentication.RequestValidationInput
				setRequestOperation(ctx, input.Route.Operation.OperationID, input.PathParams)
				return nil
			},
		},
		Skipper: func(request *http.Request) bool {
			return request.URL.Path != "/api/v1" && !strings.HasPrefix(request.URL.Path, "/api/v1/")
		},
		ErrorHandlerWithOpts: func(ctx context.Context, validationErr error, writer http.ResponseWriter, request *http.Request, options nethttpmiddleware.ErrorHandlerOpts) {
			if matched := options.MatchedRoute; matched != nil {
				setRequestOperation(ctx, matched.Route.Operation.OperationID, matched.PathParams)
			}
			status := options.StatusCode
			var requestErr *openapi3filter.RequestError
			if errors.As(validationErr, &requestErr) {
				status = http.StatusBadRequest
			}
			if status < http.StatusBadRequest {
				status = http.StatusBadRequest
			}
			httpserver.WriteError(writer, request, problemError(status, "invalid_request", "Invalid request"))
		},
	})(next)
}
