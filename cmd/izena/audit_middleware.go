package main

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/getkin/kin-openapi/routers"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/observability"
	"github.com/izenadns/izena/internal/requestcontext"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

type auditMiddlewareMarker struct {
	route                   *routers.Route
	policy                  auditMutationPolicy
	input                   audit.Input
	actor                   authz.Principal
	authenticationAttempted bool
	errorCode               string
}

type auditMiddlewareMarkerKey struct{}

func auditMutationMiddleware(next http.Handler, writer *audit.Writer, sessions *session.Service, bearer bearerRequestAuthenticator) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if !unsafeMethod(request.Method) {
			next.ServeHTTP(response, request)
			return
		}
		marker := &auditMiddlewareMarker{}
		ctx := context.WithValue(audit.WithRequestMarker(request.Context()), auditMiddlewareMarkerKey{}, marker)
		request = request.WithContext(ctx)
		capture := middleware.NewWrapResponseWriter(response, request.ProtoMajor)
		next.ServeHTTP(capture, request)
		if marker.input.Action == "" || audit.RequestRecorded(ctx) {
			return
		}

		actor := marker.actor
		if actor.ID == uuid.Nil {
			if marker.authenticationAttempted || marker.route == nil {
				return
			}
			// Validation can reject the request before the generated handler
			// authenticates. Resolve the actor once for that audit event.
			var err error
			_, actor, err = identifyAPIRequest(request, routeSecurity(marker.route), sessions, bearer, "")
			if err != nil {
				return
			}
			observability.SetPrincipal(ctx, string(actor.Kind), actor.ID.String())
		}
		status := audit.StatusSucceeded
		if capture.Status() >= http.StatusBadRequest {
			status = audit.StatusFailed
		}
		errorCode := marker.errorCode
		if errorCode == "" {
			errorCode = auditStatusCode(capture.Status())
		}
		input := marker.input
		input.Actor = actor
		input.RequestID = auditRequestID(ctx, response)
		if status == audit.StatusFailed {
			input.ApplyRequestTarget(ctx)
			input.Details = auditErrorDetails(input.Details, audit.RequestErrorDetail(ctx))
		}
		persistContext, cancel := auditPersistenceContextWithTimeout(ctx)
		defer cancel()
		if _, err := writer.Record(persistContext, input, status, errorCode); err != nil {
			slog.ErrorContext(ctx, "audit mutation record failed", "action", input.Action)
		}
	})
}

func auditRequestID(ctx context.Context, response http.ResponseWriter) string {
	if id := observability.RequestIDFromContext(ctx); id != "" {
		return id
	}
	if id := response.Header().Get(httpserver.RequestIDHeader); id != "" {
		return id
	}
	return uuid.NewString()
}

func strictAuditMiddleware(writer *audit.Writer) api.StrictMiddlewareFunc {
	return func(next api.StrictHandlerFunc, _ string) api.StrictHandlerFunc {
		return func(ctx context.Context, response http.ResponseWriter, request *http.Request, value any) (any, error) {
			marker, _ := ctx.Value(auditMiddlewareMarkerKey{}).(*auditMiddlewareMarker)
			if marker == nil || marker.input.Action == "" {
				return next(ctx, response, request, value)
			}
			if marker.policy.DomainOwned {
				if req, ok := value.(api.SetStorageConfirmationRequestObject); ok && req.Body != nil {
					marker.input.Details["storage_confirmed"] = strconv.FormatBool(req.Body.Confirmed)
				}
				return next(ctx, response, request, value)
			}
			policy := marker.policy
			input := marker.input
			input.Actor = marker.actor
			input.RequestID = auditRequestID(ctx, response)
			if test, ok := value.(api.TestServerRequestObject); ok && test.Params.EndpointId != nil {
				input.Details = audit.Details{"operation": "testServer", "endpoint_id": test.Params.EndpointId.String()}
			}
			if request, ok := value.(api.CreateEnvironmentGrantRequestObject); ok && request.Body != nil && request.Body.PrincipalId != uuid.Nil {
				input.ResourceID = request.Body.PrincipalId.String()
				input.Details = map[string]string{"principal_kind": string(request.Body.PrincipalKind)}
			}
			// Strict auditing owns the outcome even if its audit setup fails.
			audit.MarkRequestRecorded(ctx)
			if !policy.Transactional {
				return strictAuditStandalone(writer, next, ctx, response, request, value, input)
			}
			return auditTransaction(ctx, writer, input, func(ctx context.Context) (any, error) {
				return next(ctx, response, request.WithContext(ctx), value)
			})
		}
	}
}

func strictAuditStandalone(writer *audit.Writer, next api.StrictHandlerFunc, ctx context.Context, response http.ResponseWriter, request *http.Request, value any, input audit.Input) (any, error) {
	handle, err := writer.Start(ctx, input)
	if err != nil {
		recordAuditFailure(ctx, writer, input, "audit_unavailable")
		return nil, err
	}
	result, callErr := next(ctx, response, request, value)
	status, errorCode, errorDetail := strictAuditOutcome(result, callErr)
	completion := auditCompletion(input.Action, result, input.Actor)
	completion.Details = auditErrorDetails(completion.Details, errorDetail)
	finalizeContext, cancel := auditPersistenceContextWithTimeout(ctx)
	defer cancel()
	if finalizeErr := writer.Finalize(finalizeContext, handle, status, errorCode, completion); finalizeErr != nil {
		writer.NoteFinalizationFailure()
		slog.ErrorContext(ctx, "audit event finalization failed", "action", input.Action)
	}
	return result, callErr
}

func strictAuditOutcome(result any, callErr error) (audit.Status, string, string) {
	if callErr != nil {
		status, _, detail := httpserver.ClassifyError(callErr)
		return audit.StatusFailed, auditStatusCode(status), detail
	}
	if serverTest, ok := result.(api.TestServer200JSONResponse); ok && serverTest.Status == api.ServerTestResultStatusFailed {
		if serverTest.Code != nil && *serverTest.Code != "" {
			return audit.StatusFailed, *serverTest.Code, ""
		}
		return audit.StatusFailed, "server_test_failed", ""
	}
	return audit.StatusSucceeded, "", ""
}

func auditErrorDetails(details map[string]string, detail string) map[string]string {
	if detail == "" {
		return details
	}
	if details == nil {
		details = make(map[string]string, 1)
	}
	details["error_detail"] = detail
	return details
}

func auditPersistenceContextWithTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	return requestcontext.Cleanup(ctx, 2*time.Second)
}

func recordAuditFailure(ctx context.Context, writer *audit.Writer, input audit.Input, errorCode string) {
	persistContext, cancel := auditPersistenceContextWithTimeout(ctx)
	defer cancel()
	if _, err := writer.Record(persistContext, input, audit.StatusFailed, errorCode); err != nil {
		slog.ErrorContext(ctx, "audit failure record failed", "action", input.Action)
	}
}

func rollbackAuditTransaction(ctx context.Context, tx *db.Transaction) error {
	if tx == nil {
		return nil
	}
	rollbackContext, cancel := requestcontext.Cleanup(ctx, 2*time.Second)
	defer cancel()
	return tx.Rollback(rollbackContext)
}

func auditStatusCode(status int) string {
	if status < http.StatusBadRequest {
		return ""
	}
	switch status {
	case http.StatusUnauthorized:
		return "authentication_required"
	case http.StatusForbidden:
		return "forbidden"
	case http.StatusNotFound:
		return "not_found"
	case http.StatusBadRequest:
		return "invalid_request"
	default:
		return "operation_failed"
	}
}

func auditCompletion(action audit.Action, result any, actor authz.Principal) audit.Completion {
	details := make(map[string]string)
	completion := audit.Completion{Details: details}
	if action == audit.ActionPasswordChange && actor.Kind == authz.PrincipalUser {
		completion.ResourceID = actor.ID.String()
		details["user_id"] = completion.ResourceID
	}
	switch response := result.(type) {
	case api.CreateEnvironment201JSONResponse:
		id := uuid.UUID(response.Id)
		completion.EnvironmentID = &id
		details["environment_id"] = id.String()
		details["environment_name"] = response.Name
		details["resource_name"] = response.Name
	case api.CreateUser201JSONResponse:
		completion.ResourceID = response.Id.String()
		details["user_id"] = completion.ResourceID
		details["user_name"] = response.DisplayName
		details["user_email"] = string(response.Email)
		details["resource_name"] = response.DisplayName
	case api.CreateGlobalServiceAccount201JSONResponse:
		completion.ResourceID = response.Id.String()
		details["service_account_id"] = completion.ResourceID
		details["service_account_name"] = response.Name
		details["resource_name"] = response.Name
	case api.UpdateGlobalServiceAccount200JSONResponse:
		details["service_account_id"] = uuid.UUID(response.Id).String()
		details["service_account_name"] = response.Name
		details["resource_name"] = response.Name
	case api.EnableGlobalServiceAccount200JSONResponse:
		details["service_account_id"] = uuid.UUID(response.Id).String()
		details["service_account_name"] = response.Name
		details["resource_name"] = response.Name
	case api.DisableGlobalServiceAccount200JSONResponse:
		details["service_account_id"] = uuid.UUID(response.Id).String()
		details["service_account_name"] = response.Name
		details["resource_name"] = response.Name
	case api.CreateGroup201JSONResponse:
		completion.ResourceID = response.Id.String()
		details["group_id"] = completion.ResourceID
		details["group_name"] = response.Name
		details["resource_name"] = response.Name
	case api.UpdateGroup200JSONResponse:
		details["group_id"] = uuid.UUID(response.Id).String()
		details["group_name"] = response.Name
		details["resource_name"] = response.Name
	case api.CreateGlobalServiceAccountToken201JSONResponse:
		details["token_id"] = uuid.UUID(response.Id).String()
	case api.DisableGlobalServiceAccountToken200JSONResponse:
		details["token_id"] = uuid.UUID(response.Id).String()
	case api.EnableGlobalServiceAccountToken200JSONResponse:
		details["token_id"] = uuid.UUID(response.Id).String()
	case api.CreatePersonalToken201JSONResponse:
		completion.ResourceID = response.Id.String()
		details["token_id"] = completion.ResourceID
	case api.ReplacePersonalTokenGrants200JSONResponse:
		details["token_id"] = uuid.UUID(response.Id).String()
	case api.DisablePersonalToken200JSONResponse:
		details["token_id"] = uuid.UUID(response.Id).String()
	case api.EnablePersonalToken200JSONResponse:
		details["token_id"] = uuid.UUID(response.Id).String()
	case api.CreateServer201JSONResponse:
		id := uuid.UUID(response.Id)
		completion.ServerID = &id
		details["server_id"] = id.String()
		details["server_name"] = response.Name
		details["server_provider"] = response.Provider
		details["resource_name"] = response.Name
	case api.CreateEnvironmentGrant201JSONResponse:
		addGrantPrincipalDetails(details, response.PrincipalKind, response.PrincipalId, response.PrincipalName, response.PrincipalEmail)
	case api.UpdateEnvironmentGrant200JSONResponse:
		addGrantPrincipalDetails(details, response.PrincipalKind, response.PrincipalId, response.PrincipalName, response.PrincipalEmail)
	case deletedEnvironmentGrant:
		grant := response.grant
		addGrantPrincipalDetails(details, api.EnvironmentGrantPrincipalKind(grant.Principal.Kind), grant.Principal.ID,
			optionalStringPointer(grant.PrincipalName), optionalStringPointer(openapi_types.Email(grant.PrincipalEmail)))
	case api.TestServer200JSONResponse:
		details["status"] = string(response.Status)
		if response.Code != nil && *response.Code != "" {
			details["test_code"] = *response.Code
		}
	}
	return completion
}

func addGrantPrincipalDetails(details map[string]string, kind api.EnvironmentGrantPrincipalKind, id openapi_types.UUID, name *string, email *openapi_types.Email) {
	if name != nil && *name != "" {
		details["resource_name"] = *name
	}
	if !kind.Valid() {
		return
	}
	prefix := string(kind)
	details[prefix+"_id"] = id.String()
	if name != nil {
		details[prefix+"_name"] = *name
	}
	if kind == api.EnvironmentGrantPrincipalKindUser && email != nil {
		details["user_email"] = string(*email)
	}
}

func setRequestOperation(ctx context.Context, route *routers.Route, params map[string]string) {
	if state := observability.RequestStateFromContext(ctx); state != nil {
		environmentID, serverID := "", ""
		if id := auditPathID(params["environment_id"]); id != nil {
			environmentID = id.String()
		}
		if id := auditPathID(params["server_id"]); id != nil {
			serverID = id.String()
		}
		state.SetScope(environmentID, serverID)
	}
	marker, _ := ctx.Value(auditMiddlewareMarkerKey{}).(*auditMiddlewareMarker)
	if marker == nil || marker.input.Action != "" {
		return
	}
	if policy, ok := auditPolicyForOperation(route.Operation.OperationID); ok {
		marker.route = route
		marker.policy = policy
		marker.input = auditInputForOperation(policy, params)
		switch op := route.Operation.OperationID; op {
		case "attachServerMember", "updateServerMember", "removeServerMember", "replaceTransferListeners", "setStorageConfirmation":
			marker.input.Details = audit.Details{"operation": op}
			if endpoint := auditPathID(params["endpoint_id"]); endpoint != nil {
				marker.input.Details["endpoint_id"] = endpoint.String()
			}
		}
	}
}

func auditInputForOperation(policy auditMutationPolicy, params map[string]string) audit.Input {
	input := audit.Input{
		Action:        policy.Action,
		ResourceType:  policy.ResourceType,
		EnvironmentID: auditPathID(params["environment_id"]),
		ServerID:      auditPathID(params["server_id"]),
	}
	if zoneID, err := url.PathUnescape(params["zone_id"]); err == nil && utf8.RuneCountInString(zoneID) <= 255 && utf8.ValidString(zoneID) && !strings.ContainsAny(zoneID, "\x00\r\n") {
		input.ZoneID = zoneID
	}
	if policy.ResourceIDParameter == "zone_id" {
		input.ResourceID = input.ZoneID
	} else if id := auditPathID(params[policy.ResourceIDParameter]); id != nil {
		input.ResourceID = id.String()
	}
	switch policy.ResourceType {
	case "global_administrator", "grant":
		if input.ResourceID != "" {
			switch kind := authz.PrincipalKind(params["principal_kind"]); kind {
			case authz.PrincipalUser, authz.PrincipalGroup, authz.PrincipalServiceAccount:
				input.Details = map[string]string{"principal_kind": string(kind)}
			}
		}
	case "service_account_token":
		if accountID := auditPathID(params["service_account_id"]); accountID != nil {
			input.Details = map[string]string{"service_account_id": accountID.String()}
		}
	}
	return input
}

func auditPathID(value string) *uuid.UUID {
	id, err := uuid.Parse(value)
	if err != nil || id == uuid.Nil {
		return nil
	}
	return &id
}

// Validate the member before acquiring the transaction lock.
// Only the local change and its audit commit together.
func (h apiHandler) applyMemberChange(ctx context.Context, endpoint uuid.UUID, apply func(context.Context) error) error {
	marker, _ := ctx.Value(auditMiddlewareMarkerKey{}).(*auditMiddlewareMarker)
	if marker == nil || h.audits == nil {
		return audit.ErrAuditUnavailable
	}
	input := marker.input
	input.Actor = marker.actor
	input.RequestID = observability.RequestIDFromContext(ctx)
	if input.RequestID == "" {
		input.RequestID = uuid.NewString()
	}
	if endpoint != uuid.Nil {
		input.Details["endpoint_id"] = endpoint.String()
	}
	audit.MarkRequestRecorded(ctx)
	_, err := auditTransaction(ctx, h.audits.Writer(), input, func(ctx context.Context) (any, error) {
		return nil, relationshipError(apply(ctx))
	})
	return err
}

func auditTransaction(ctx context.Context, writer *audit.Writer, input audit.Input, apply func(context.Context) (any, error)) (any, error) {
	tx, err := writer.BeginLockedTransaction(ctx)
	if err != nil {
		recordAuditFailure(ctx, writer, input, "audit_unavailable")
		return nil, err
	}
	transactionDone := false
	defer func() {
		if !transactionDone {
			_ = rollbackAuditTransaction(ctx, tx)
		}
	}()
	txContext := db.WithTransaction(ctx, tx)
	handle, err := writer.Start(txContext, input)
	if err != nil {
		_ = rollbackAuditTransaction(ctx, tx)
		transactionDone = true
		recordAuditFailure(ctx, writer, input, "audit_unavailable")
		return nil, err
	}
	result, callErr := apply(txContext)
	status, errorCode, errorDetail := strictAuditOutcome(result, callErr)
	if status == audit.StatusFailed {
		_ = rollbackAuditTransaction(ctx, tx)
		transactionDone = true
		input.Details = auditErrorDetails(input.Details, errorDetail)
		recordAuditFailure(ctx, writer, input, errorCode)
		return result, callErr
	}
	finalizeContext, cancel := auditPersistenceContextWithTimeout(txContext)
	defer cancel()
	if finalizeErr := writer.Finalize(finalizeContext, handle, audit.StatusSucceeded, "", auditCompletion(input.Action, result, input.Actor)); finalizeErr != nil {
		_ = rollbackAuditTransaction(ctx, tx)
		transactionDone = true
		writer.NoteFinalizationFailure()
		recordAuditFailure(ctx, writer, input, "audit_unavailable")
		return nil, audit.ErrAuditUnavailable
	}
	if commitErr := tx.Commit(finalizeContext); commitErr != nil {
		transactionDone = true
		writer.NoteFinalizationFailure()
		slog.ErrorContext(ctx, "audit transaction commit outcome unknown", "action", input.Action)
		return nil, audit.ErrAuditUnavailable
	}
	transactionDone = true
	return result, callErr
}
