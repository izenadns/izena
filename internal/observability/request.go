package observability

import (
	"context"
	"sync"
)

// RequestState is the mutable, request-scoped correlation record shared by
// middleware layers. The pointer is placed in context once so authentication
// and tracing can enrich the record even when they replace the *http.Request
// context while dispatching to generated handlers.
type RequestState struct {
	mu sync.RWMutex

	requestID     string
	principalKind string
	principalID   string
	environmentID string
	serverID      string
	route         string
	traceID       string
	spanID        string
	errorCode     string
}

type requestStateKey struct{}

// RequestStateFromContext returns the shared request state, when one exists.
func RequestStateFromContext(ctx context.Context) *RequestState {
	state, _ := ctx.Value(requestStateKey{}).(*RequestState)
	return state
}

// RequestIDFromContext returns the validated correlation ID assigned to a request.
func RequestIDFromContext(ctx context.Context) string {
	if state := RequestStateFromContext(ctx); state != nil {
		return state.RequestID()
	}
	return ""
}

// EnsureRequestState returns an existing state or a context carrying a newly
// allocated one.
func EnsureRequestState(ctx context.Context) (*RequestState, context.Context) {
	if state := RequestStateFromContext(ctx); state != nil {
		return state, ctx
	}
	state := &RequestState{}
	return state, context.WithValue(ctx, requestStateKey{}, state)
}

func SetPrincipal(ctx context.Context, kind, id string) {
	if state := RequestStateFromContext(ctx); state != nil {
		state.SetPrincipal(kind, id)
	}
}

func SetErrorCode(ctx context.Context, code string) {
	if state := RequestStateFromContext(ctx); state != nil {
		state.SetErrorCode(code)
	}
}

func (s *RequestState) SetRequestID(value string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.requestID = safeField(value, 128)
	s.mu.Unlock()
}

func (s *RequestState) RequestID() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.requestID
}

func (s *RequestState) SetPrincipal(kind, id string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.principalKind, s.principalID = safeField(kind, 64), safeField(id, 128)
	s.mu.Unlock()
}

func (s *RequestState) SetScope(environmentID, serverID string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.environmentID, s.serverID = safeField(environmentID, 128), safeField(serverID, 128)
	s.mu.Unlock()
}

func (s *RequestState) SetRoute(route string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.route = safeField(route, 256)
	s.mu.Unlock()
}

func (s *RequestState) Route() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.route
}

func (s *RequestState) SetTrace(traceID, spanID string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.traceID, s.spanID = safeField(traceID, 128), safeField(spanID, 128)
	s.mu.Unlock()
}

func (s *RequestState) SetErrorCode(code string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.errorCode = safeField(code, 128)
	s.mu.Unlock()
}

type requestSnapshot struct {
	requestID, principalKind, principalID string
	environmentID, serverID               string
	traceID, spanID                       string
	errorCode                             string
}

func (s *RequestState) snapshot() requestSnapshot {
	if s == nil {
		return requestSnapshot{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return requestSnapshot{
		requestID: s.requestID, principalKind: s.principalKind, principalID: s.principalID,
		environmentID: s.environmentID, serverID: s.serverID, traceID: s.traceID, spanID: s.spanID,
		errorCode: s.errorCode,
	}
}

func safeField(value string, max int) string {
	if len(value) == 0 || len(value) > max {
		return ""
	}
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return ""
		}
	}
	return value
}
