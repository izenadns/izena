package main

import (
	"github.com/getkin/kin-openapi/openapi3filter"

	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/httpserver"
)

// Resource routes extend the common HTTP contract at the product boundary.
type resourceRoutes struct {
	parentKind, parentParameter, itemParameter string
	mutations                                  map[string]auditMutationPolicy
	operationDetails                           func(*audit.Input, string, map[string]string)
	requestDetails                             func(*audit.Input, any)
	completeAudit                              func(*audit.Completion, any)
	failureCode                                func(any) string
	validationProblem                          func(*openapi3filter.RequestValidationInput, error) *httpserver.ProblemError
	serviceProblem                             func(error) *httpserver.ProblemError
}
