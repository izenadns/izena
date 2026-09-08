// Package pdns contains the project-owned PowerDNS Authoritative adapter.
//
// The package deliberately exposes no PowerDNS-generated types.  Server
// configuration is validated and converted into one origin-pinned client so
// credentials cannot accidentally be sent to a different host.
package pdns

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

const (
	defaultTimeout       = 10 * time.Second
	defaultActionTimeout = 60 * time.Second
	minimumTLSVersion    = tls.VersionTLS12
	defaultServerID      = "localhost"
	maxServerIDLength    = 255
	maxBaseURLLength     = 2048
	maxCABundlePEMLength = 1024 * 1024
)

var (
	ErrInvalidServerURL = errors.New("invalid PowerDNS server URL")
	ErrInvalidServerTLS = errors.New("invalid PowerDNS server CA bundle")
	ErrInvalidServer    = errors.New("invalid PowerDNS server configuration")
	ErrAuthentication   = errors.New("PowerDNS authentication failed")
	ErrNotFound         = errors.New("PowerDNS resource not found")
	ErrConflict         = errors.New("PowerDNS request conflicted")
	ErrValidation       = errors.New("PowerDNS request was rejected")
	ErrTimeout          = errors.New("PowerDNS request timed out")
	ErrUnavailable      = errors.New("PowerDNS is unavailable")
	ErrTLS              = errors.New("PowerDNS TLS negotiation failed")
	ErrRedirect         = errors.New("PowerDNS redirect rejected")
	ErrMalformed        = errors.New("PowerDNS response was malformed")
	ErrResponseTooLarge = errors.New("PowerDNS response exceeded its size limit")
)

const (
	maxResponseBytes = 2 * 1024 * 1024
	// Large zone responses can contain a complete RRset accepted by the 16 MiB
	// request-body limit plus the PowerDNS zone envelope and JSON headroom.
	maxLargeResponseBytes = 32 * 1024 * 1024
)

// Error is a safe, typed adapter failure. It intentionally omits upstream
// response bodies and dependency error text, which may contain credentials or
// infrastructure details.
type Error struct {
	Kind       error
	StatusCode int
	Code       string
	Detail     string
	Cause      error
}

func (e *Error) Error() string {
	if e == nil || e.Kind == nil {
		return "PowerDNS request failed"
	}
	if e.Code == "" {
		return e.Kind.Error()
	}
	return fmt.Sprintf("%s (%s)", e.Kind, e.Code)
}

func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return errors.Join(e.Kind, safeContextError(e.Cause))
}

func safeContextError(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// ErrorDetail returns the PowerDNS API's rejection reason.
func ErrorDetail(err error) string {
	var value *Error
	if !errors.As(err, &value) || value == nil {
		return ""
	}
	return value.Detail
}

// ErrorStatusCode returns the upstream HTTP status when one was available.
func ErrorStatusCode(err error) int {
	var value *Error
	if !errors.As(err, &value) || value == nil {
		return 0
	}
	return value.StatusCode
}

// Response contains a bounded PowerDNS response body. Callers must treat the
// body as adapter data and never include it in user-facing errors.
type Response struct {
	StatusCode int
	Body       []byte
}

// Config is the minimum persisted server material required to create an
// origin-pinned client. APIKey is optional while constructing a client so
// URL/TLS validation can happen before decrypting a stored credential.
type Config struct {
	// ConnectionID scopes reusable transports to one Izena connection. It is
	// required only by TransportPool; it is not sent upstream.
	ConnectionID        string
	BaseURL             string
	ServerID            string
	APIKey              string
	CABundlePEM         string
	Timeout             time.Duration
	ActionTimeout       time.Duration
	MaxIdleConns        int
	MaxIdleConnsPerHost int
	Metrics             Observer
	Tracer              trace.Tracer
}

// Observer receives bounded PowerDNS operation outcomes. Implementations
// must not use server, zone or record values as metric labels.
type Observer interface {
	ObservePDNS(operation, statusClass string, duration time.Duration)
}

// Client is a PowerDNS client bound to one validated origin and server ID.
type Client struct {
	baseURL       url.URL
	serverID      string
	apiKey        string
	timeout       time.Duration
	actionTimeout time.Duration
	http          *http.Client
	metrics       Observer
	tracer        trace.Tracer
}

// NormalizeBaseURL validates and normalizes a persisted server base URL. It
// preserves a reverse-proxy path prefix while rejecting URL features that
// could change the origin or make request composition ambiguous.
func NormalizeBaseURL(raw string) (string, error) {
	if len(raw) == 0 || len(raw) > maxBaseURLLength {
		return "", ErrInvalidServerURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.Opaque != "" {
		return "", ErrInvalidServerURL
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return "", ErrInvalidServerURL
	}
	if u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" {
		return "", ErrInvalidServerURL
	}
	if u.RawPath != "" && u.RawPath != u.EscapedPath() {
		return "", ErrInvalidServerURL
	}
	if strings.Contains(strings.ToLower(u.RawPath), "%2f") {
		return "", ErrInvalidServerURL
	}
	segments := strings.Split(u.Path, "/")
	for index, segment := range segments {
		if segment == "" && index != 0 && index != len(segments)-1 {
			return "", ErrInvalidServerURL
		}
		if segment == "." || segment == ".." || strings.ContainsRune(segment, '\\') {
			return "", ErrInvalidServerURL
		}
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u.String(), nil
}

// NewClient validates server configuration and creates an HTTP client whose
// redirect, proxy and TLS behavior is fixed by the application. It never
// disables certificate verification.
func NewClient(config Config) (*Client, error) {
	base, err := NormalizeBaseURL(config.BaseURL)
	if err != nil {
		return nil, err
	}
	serverID := config.ServerID
	if serverID == "" {
		serverID = defaultServerID
	}
	if len(serverID) > maxServerIDLength || strings.TrimSpace(serverID) == "" || strings.ContainsAny(serverID, "\r\n") {
		return nil, ErrInvalidServer
	}
	if strings.ContainsAny(serverID, "\\?#") {
		return nil, ErrInvalidServer
	}
	for _, segment := range strings.Split(serverID, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return nil, ErrInvalidServer
		}
	}
	if len(config.CABundlePEM) > maxCABundlePEMLength {
		return nil, ErrInvalidServerTLS
	}
	tlsConfig, err := tlsConfig(config.CABundlePEM)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(base)
	if err != nil {
		return nil, ErrInvalidServerURL
	}
	timeout := config.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	actionTimeout := config.ActionTimeout
	if actionTimeout <= 0 {
		actionTimeout = defaultActionTimeout
	}
	transportTimeout := timeout
	if actionTimeout > transportTimeout {
		transportTimeout = actionTimeout
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: transportTimeout, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          config.MaxIdleConns,
		MaxIdleConnsPerHost:   config.MaxIdleConnsPerHost,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   transportTimeout,
		ResponseHeaderTimeout: transportTimeout,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       tlsConfig,
	}
	return &Client{
		baseURL:       *u,
		serverID:      serverID,
		apiKey:        config.APIKey,
		timeout:       timeout,
		actionTimeout: actionTimeout,
		http: &http.Client{
			Transport: transport,
			// Request contexts carry the normal or action-specific deadline.
			// Keeping Client.Timeout unset lets long-running administrative
			// actions use their distinct bounded timeout.
			Timeout: 0,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		metrics: config.Metrics,
		tracer:  config.Tracer,
	}, nil
}

func tlsConfig(caBundlePEM string) (*tls.Config, error) {
	if caBundlePEM == "" {
		return &tls.Config{MinVersion: minimumTLSVersion}, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM([]byte(caBundlePEM)) {
		return nil, ErrInvalidServerTLS
	}
	return &tls.Config{MinVersion: minimumTLSVersion, RootCAs: pool}, nil
}

// endpoint builds only adapter-owned API paths. Path segments are escaped
// individually and the persisted origin/path prefix is never replaced.
func (c *Client) endpoint(parts ...string) (*url.URL, error) {
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, "/\\?#\r\n") {
			return nil, ErrInvalidServer
		}
	}
	u := c.baseURL
	prefix := strings.TrimRight(u.Path, "/")
	escapedPrefix := strings.TrimRight(u.EscapedPath(), "/")
	serverEscaped := url.PathEscape(c.serverID)
	u.Path = prefix + "/api/v1/servers/" + c.serverID
	u.RawPath = escapedPrefix + "/api/v1/servers/" + serverEscaped
	if len(parts) > 0 {
		for _, part := range parts {
			u.Path += "/" + part
			u.RawPath += "/" + url.PathEscape(part)
		}
	}
	// path.Clean is only used as an invariant check; it must never rewrite the
	// persisted prefix or a server identifier.
	if path.Clean(u.Path) != u.Path {
		return nil, ErrInvalidServerURL
	}
	return &u, nil
}

// Do executes an origin-pinned request with bounded response reads and no
// automatic retry. The caller controls mutation semantics by choosing the
// method; this adapter never repeats a request.
func (c *Client) Do(ctx context.Context, method string, parts []string, body []byte) (Response, error) {
	return c.doWithQueryLimit(ctx, method, parts, nil, body, maxResponseBytes)
}

func (c *Client) doWithQueryLimit(ctx context.Context, method string, parts []string, query url.Values, body []byte, maxBytes int) (Response, error) {
	return c.doWithQueryLimitTimeout(ctx, method, parts, query, body, maxBytes, c.timeout)
}

func (c *Client) doWithQueryLimitTimeout(ctx context.Context, method string, parts []string, query url.Values, body []byte, maxBytes int, timeout time.Duration) (Response, error) {
	operation := operationLabel(method, parts)
	started := time.Now()
	statusClass := "error"
	var span trace.Span
	if c.tracer != nil {
		ctx, span = c.tracer.Start(ctx, "pdns "+operation, trace.WithSpanKind(trace.SpanKindClient), trace.WithAttributes(attribute.String("izena.pdns.operation", operation)))
	}
	defer func() {
		if c.metrics != nil {
			c.metrics.ObservePDNS(operation, statusClass, time.Since(started))
		}
		if span != nil {
			if statusClass != "2xx" {
				span.SetStatus(codes.Error, "")
			}
			span.End()
		}
	}()
	u, err := c.endpoint(parts...)
	if err != nil {
		return Response{}, err
	}
	if query != nil {
		u.RawQuery = query.Encode()
	}
	requestContext := ctx
	cancel := func() {}
	if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > timeout {
		requestContext, cancel = context.WithTimeout(ctx, timeout)
	}
	defer cancel()
	req, err := http.NewRequestWithContext(requestContext, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return Response{}, &Error{Kind: ErrInvalidServerURL}
	}
	req.Header.Set("Accept", "application/json")
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.apiKey != "" {
		req.Header.Set("X-API-Key", c.apiKey)
	}
	response, err := c.http.Do(req)
	if err != nil {
		if errors.Is(requestContext.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
			return Response{}, &Error{Kind: ErrTimeout, Code: "timeout", Cause: context.DeadlineExceeded}
		}
		if errors.Is(requestContext.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
			return Response{}, &Error{Kind: ErrUnavailable, Code: "canceled", Cause: context.Canceled}
		}
		if isTLSFailure(err) {
			return Response{}, &Error{Kind: ErrTLS, Code: "tls_failure"}
		}
		return Response{}, &Error{Kind: ErrUnavailable, Code: "unavailable"}
	}
	statusClass = pdnsStatusClass(response.StatusCode)
	defer func() {
		_ = response.Body.Close()
	}()
	limited := io.LimitReader(response.Body, int64(maxBytes)+1)
	responseBody, err := io.ReadAll(limited)
	if err != nil {
		statusClass = "error"
		if errors.Is(requestContext.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
			return Response{}, &Error{Kind: ErrTimeout, Code: "timeout", Cause: context.DeadlineExceeded}
		}
		if errors.Is(err, context.Canceled) {
			return Response{}, &Error{Kind: ErrUnavailable, Code: "canceled", Cause: context.Canceled}
		}
		var timeoutErr net.Error
		if errors.As(err, &timeoutErr) && timeoutErr.Timeout() {
			return Response{}, &Error{Kind: ErrTimeout, Code: "timeout"}
		}
		return Response{}, &Error{Kind: ErrUnavailable, Code: "read_failed"}
	}
	if len(responseBody) > maxBytes {
		statusClass = "error"
		return Response{}, &Error{Kind: ErrResponseTooLarge, StatusCode: response.StatusCode, Code: "response_too_large"}
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return Response{}, statusError(response.StatusCode, responseBody)
	}
	return Response{StatusCode: response.StatusCode, Body: responseBody}, nil
}

func operationLabel(method string, parts []string) string {
	family := "unknown"
	if len(parts) > 0 && parts[0] != "" {
		family = strings.ToLower(parts[0])
	}
	return strings.ToUpper(method) + " " + metricSafeLabel(family, 32)
}

func metricSafeLabel(value string, max int) string {
	if value == "" || len(value) > max || strings.ContainsAny(value, "\r\n") {
		return "unknown"
	}
	return value
}

func pdnsStatusClass(status int) string {
	switch {
	case status >= 200 && status < 300:
		return "2xx"
	case status >= 300 && status < 400:
		return "3xx"
	case status >= 400 && status < 500:
		return "4xx"
	case status >= 500 && status < 600:
		return "5xx"
	default:
		return "unknown"
	}
}

func statusError(status int, body []byte) *Error {
	detail := responseDetail(body)
	switch status {
	case http.StatusRequestTimeout, http.StatusGatewayTimeout:
		return &Error{Kind: ErrTimeout, StatusCode: status, Code: "timeout", Detail: detail}
	case http.StatusUnauthorized, http.StatusForbidden:
		return &Error{Kind: ErrAuthentication, StatusCode: status, Code: "authentication_failed", Detail: detail}
	case http.StatusNotFound:
		return &Error{Kind: ErrNotFound, StatusCode: status, Code: "not_found", Detail: detail}
	case http.StatusConflict:
		return &Error{Kind: ErrConflict, StatusCode: status, Code: "conflict", Detail: detail}
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return &Error{Kind: ErrValidation, StatusCode: status, Code: "validation_failed", Detail: detail}
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return &Error{Kind: ErrRedirect, StatusCode: status, Code: "redirect_rejected", Detail: detail}
	default:
		return &Error{Kind: ErrUnavailable, StatusCode: status, Code: "unavailable", Detail: detail}
	}
}

const maxResponseDiagnosticLength = 512

func responseDetail(body []byte) string {
	var response struct {
		Error  string   `json:"error"`
		Errors []string `json:"errors"`
	}
	if json.Unmarshal(body, &response) != nil || response.Error == "" {
		return ""
	}
	detail := strings.Join(append([]string{response.Error}, response.Errors...), "; ")
	detail = strings.Join(strings.Fields(detail), " ")
	if strings.ContainsRune(detail, '\x00') {
		return ""
	}
	if len(detail) > maxResponseDiagnosticLength {
		end := maxResponseDiagnosticLength - len("...")
		for !utf8.RuneStart(detail[end]) {
			end--
		}
		detail = detail[:end] + "..."
	}
	return detail
}

func isTLSFailure(err error) bool {
	var certErr x509.UnknownAuthorityError
	var hostnameErr x509.HostnameError
	var invalidCertErr x509.CertificateInvalidError
	var verificationErr *tls.CertificateVerificationError
	var recordErr tls.RecordHeaderError
	return errors.As(err, &certErr) || errors.As(err, &hostnameErr) || errors.As(err, &invalidCertErr) || errors.As(err, &verificationErr) || errors.As(err, &recordErr)
}
