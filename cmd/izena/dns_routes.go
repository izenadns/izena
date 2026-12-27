package main

import (
	"errors"
	"net/http"
	"time"

	"github.com/getkin/kin-openapi/openapi3filter"

	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/providerlimit"
)

func dnsValidationProblem(input *openapi3filter.RequestValidationInput, err error) *httpserver.ProblemError {
	var tooLarge *http.MaxBytesError
	if input.Route.Operation.OperationID == "patchRRsetMembers" && errors.As(err, &tooLarge) {
		return problemError(413, "rrset_patch_too_large", "The original RRset and changes exceed the request size limit.")
	}
	var requestErr *openapi3filter.RequestError
	const version = "Izena-Expected-Version"
	if errors.As(err, &requestErr) && requestErr.Parameter != nil && requestErr.Parameter.Name == version && input.Request.Header.Get(version) == "" {
		return problemError(428, "dns_version_required", "Supply the original zone or record edit condition")
	}
	return nil
}

func providerProblem(err error) *httpserver.ProblemError {
	var deferred *providerlimit.Deferred
	if errors.As(err, &deferred) {
		problem := problemError(503, "provider_busy", "The provider request was deferred. Try again later.")
		if deferred.Upstream {
			problem = problemError(429, "provider_rate_limited", "The DNS provider rate limit was reached. Try again later.")
		}
		problem.RetryAfter = max(1, int((deferred.RetryAfter-1)/time.Second)+1)
		return problem
	}

	return nil
}
