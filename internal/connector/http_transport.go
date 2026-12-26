package connector

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/izenadns/izena-connector-interface/abi"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/providerlimit"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/net/http/httpguts"
)

const maxHTTPBody = 32 << 20

type HTTPOptions struct {
	MutationSlots                     int
	Admission                         providerlimit.Store
	Limits                            providerlimit.Limits
	Timeout, ActionTimeout            time.Duration
	MaxIdleConns, MaxIdleConnsPerHost int
	Metrics                           interface {
		ObserveDNSProvider(ctx context.Context, provider, operation string, status int, errorType string, duration time.Duration)
	}
	Tracer trace.Tracer
}

type httpConnection struct {
	zoneCache bool
	bucket    string
	interval  time.Duration
	burst     int
	provider  string
	settings  map[string]string
	base      url.URL
	headers   http.Header
	secrets   []string
	options   HTTPOptions
	client    *http.Client
}

func validateManifest(manifest abi.Manifest) error {
	if manifest.Description.ID == "" || manifest.Description.Name == "" {
		return connector.ErrMalformed
	}
	if limit := manifest.HTTP.DefaultRateLimit; limit != nil && !providerlimit.Limit(*limit).Valid() {
		return connector.ErrMalformed
	}
	fields := make(map[string]connector.ConnectionField)
	for _, field := range manifest.Description.ConnectionFields {
		if field.Key == "" || fields[field.Key].Key != "" {
			return connector.ErrMalformed
		}
		fields[field.Key] = field
	}
	address := fields[manifest.HTTP.URLSetting]
	ca := fields[manifest.HTTP.CASetting]
	if !address.URL || address.Secret || manifest.HTTP.CASetting != "" && (ca.Key == "" || ca.Secret) {
		return connector.ErrMalformed
	}
	seen := make(map[string]bool)
	for _, credential := range manifest.HTTP.Credentials {
		header := http.CanonicalHeaderKey(credential.Header)
		if !httpguts.ValidHeaderFieldName(header) || !httpguts.ValidHeaderFieldValue(credential.Prefix) ||
			!fields[credential.SecretField].Secret || seen[header] {
			return connector.ErrMalformed
		}
		if reservedHeader(header) {
			return connector.ErrMalformed
		}
		seen[header] = true
	}
	return nil
}

func reservedHeader(name string) bool {
	switch name {
	case "Host", "Connection", "Proxy-Connection", "Proxy-Authorization", "Content-Length", "Transfer-Encoding",
		"Trailer", "Te", "Upgrade", "Expect", "Idempotency-Key", "X-Idempotency-Key",
		"Forwarded", "X-Original-Url", "X-Rewrite-Url":
		return true
	}
	return strings.HasPrefix(name, "X-Forwarded-")
}

func publicSettings(description connector.Description, settings map[string]string) map[string]string {
	result := make(map[string]string, len(settings))
	for _, field := range description.ConnectionFields {
		if value, ok := settings[field.Key]; ok && !field.Secret {
			result[field.Key] = value
		}
	}
	return result
}

func (p *transportPool) bind(manifest abi.Manifest, config connector.ConnectionConfig) (*httpConnection, error) {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return nil, connector.ErrUnavailable
	}
	binding := manifest.HTTP
	base, err := upstreamURL(config.Settings[binding.URLSetting])
	if err != nil {
		return nil, err
	}
	ca := config.Settings[binding.CASetting]
	tlsConfig, err := upstreamTLS(ca)
	if err != nil {
		return nil, err
	}
	headers := make(http.Header)
	var secrets []string
	for _, credential := range binding.Credentials {
		headers[http.CanonicalHeaderKey(credential.Header)] = nil
		if value := config.Secrets[credential.SecretField]; value != "" {
			secrets = append(secrets, value)
			value = credential.Prefix + value
			if !httpguts.ValidHeaderFieldValue(value) {
				return nil, connector.ErrAuthentication
			}
			headers.Set(credential.Header, value)
		}
	}
	budget := max(p.options.Timeout, p.options.ActionTimeout)
	template := &http.Transport{
		DialContext:            (&net.Dialer{Timeout: budget, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           p.options.MaxIdleConns,
		MaxIdleConnsPerHost:    p.options.MaxIdleConnsPerHost,
		MaxConnsPerHost:        cap(p.slots),
		IdleConnTimeout:        90 * time.Second,
		TLSHandshakeTimeout:    budget,
		ResponseHeaderTimeout:  budget,
		ExpectContinueTimeout:  time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		TLSClientConfig:        tlsConfig,
	}
	var transport http.RoundTripper = template
	if config.ConnectionID != "" {
		transport = &pooledTransport{
			pool: p, key: config.ConnectionID,
			settings: transportSettings{origin: base.String(), caBundle: ca}, template: template,
		}
	} else {
		// Connections without a persistent ID cannot share idle sockets.
		template.DisableKeepAlives = true
	}
	origin := providerlimit.Origin(base)
	if origin == "" {
		return nil, connector.ErrInvalidServerURL
	}
	limit := p.options.Limits.For(origin, (*providerlimit.Limit)(binding.DefaultRateLimit))
	return &httpConnection{
		zoneCache: manifest.ZoneCache && manifest.Description.SharedStorage && config.ConnectionID != "",
		bucket:    manifest.Description.ID + " " + origin, interval: time.Duration((1000000+limit.Rate-1)/limit.Rate) * time.Microsecond, burst: limit.Burst,
		provider: manifest.Description.ID, settings: publicSettings(manifest.Description, config.Settings), base: *base,
		headers: headers, secrets: secrets, options: p.options,
		client: &http.Client{Transport: transport, CheckRedirect: rejectRedirect},
	}, nil
}

func rejectRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func upstreamURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") ||
		u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" ||
		u.ForceQuery || u.Fragment != "" || strings.Contains(strings.ToLower(u.EscapedPath()), "%2f") ||
		strings.ContainsAny(u.Path, "\\\r\n\x00") {
		return nil, connector.ErrInvalidServerURL
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = strings.TrimRight(u.RawPath, "/")
	if u.Path != "" && path.Clean(u.Path) != u.Path {
		return nil, connector.ErrInvalidServerURL
	}
	return u, nil
}

func upstreamTLS(ca string) (*tls.Config, error) {
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if ca == "" {
		return config, nil
	}
	if len(ca) > 1<<20 {
		return nil, connector.ErrInvalidServerTLS
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM([]byte(ca)) {
		return nil, connector.ErrInvalidServerTLS
	}
	config.RootCAs = pool
	return config, nil
}

func (c *httpConnection) endpoint(parts []string, query url.Values) (url.URL, error) {
	u := c.base
	decoded, escaped := u.Path, u.EscapedPath()
	for _, part := range parts {
		if part == "" || strings.ContainsAny(part, "\\?#\r\n\x00") {
			return url.URL{}, connector.ErrInvalidServer
		}
		for _, segment := range strings.Split(part, "/") {
			if segment == "" || segment == "." || segment == ".." {
				return url.URL{}, connector.ErrInvalidServer
			}
		}
		decoded += "/" + part
		escaped += "/" + url.PathEscape(part)
	}
	u.Path, u.RawPath, u.RawQuery = decoded, escaped, query.Encode()
	return u, nil
}

func (c *httpConnection) exchange(ctx context.Context, op abi.Operation, request abi.HTTPRequest) (abi.HTTPResponse, error) {
	u, err := c.endpoint(request.Parts, request.Query)
	if err != nil {
		return abi.HTTPResponse{}, err
	}
	timeout := c.options.Timeout
	if request.Action && canMutate(op) {
		timeout = c.options.ActionTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	started := time.Now()
	// errorType follows the error.type convention: empty on success, the HTTP
	// status for an unsuccessful response, or the connector error code.
	status, errorType := 0, "_OTHER"
	if c.options.Tracer != nil {
		var span trace.Span
		ctx, span = c.options.Tracer.Start(ctx, "dns.provider "+string(op), trace.WithSpanKind(trace.SpanKindClient))
		defer func() {
			if errorType != "" {
				span.SetStatus(codes.Error, "")
			}
			span.End()
		}()
	}
	if c.options.Metrics != nil {
		defer func() {
			c.options.Metrics.ObserveDNSProvider(ctx, c.provider, string(op), status, errorType, time.Since(started))
		}()
	}
	var body io.Reader
	if len(request.Body) != 0 {
		// A non-rewindable body avoids automatic resends on HTTP transport errors.
		body = io.NopCloser(bytes.NewReader(request.Body))
	}
	req, err := http.NewRequestWithContext(ctx, request.Method, u.String(), body)
	if err != nil {
		return abi.HTTPResponse{}, connector.ErrInvalidServerURL
	}
	for name, values := range request.Headers {
		header := http.CanonicalHeaderKey(name)
		_, credentialHeader := c.headers[header]
		if !httpguts.ValidHeaderFieldName(header) || reservedHeader(header) || credentialHeader ||
			header == "Authorization" || header == "Cookie" {
			return abi.HTTPResponse{}, connector.ErrValidation
		}
		for _, value := range values {
			if !httpguts.ValidHeaderFieldValue(value) {
				return abi.HTTPResponse{}, connector.ErrValidation
			}
			req.Header.Add(header, value)
		}
	}
	if body != nil {
		req.ContentLength = int64(len(request.Body))
	}
	maps.Copy(req.Header, c.headers)
	if err := c.waitForCredit(ctx, true); err != nil {
		errorType = "provider_busy"
		return abi.HTTPResponse{}, err
	}
	if call, ok := ctx.Value(callKey{}).(*invocation); ok && !readMethod(request.Method) {
		call.wrote = true
	}
	response, err := c.client.Do(req)
	if err != nil {
		failure := upstreamFailure(ctx, err)
		errorType = failure.Code
		return abi.HTTPResponse{}, failure
	}
	defer func() { _ = response.Body.Close() }()
	status = response.StatusCode
	if status == http.StatusTooManyRequests && c.options.Admission != nil {
		errorType = "429"
		return abi.HTTPResponse{}, c.throttle(ctx, response.Header)
	}
	content, err := io.ReadAll(io.LimitReader(response.Body, int64(request.Limit)+1))
	if err != nil {
		failure := upstreamFailure(ctx, err)
		// Once the upstream has refused the request, losing its diagnostic
		// body must not turn it into a transport-only failure eligible for rerouting.
		if status/100 != 2 {
			failure.StatusCode = status
		}
		errorType = failure.Code
		return abi.HTTPResponse{}, failure
	}
	if len(content) > request.Limit {
		errorType = "response_too_large"
		return abi.HTTPResponse{}, &connector.Error{Kind: connector.ErrResponseTooLarge, StatusCode: response.StatusCode, Code: errorType}
	}
	errorType = ""
	if response.StatusCode/100 != 2 {
		errorType = strconv.Itoa(response.StatusCode)
	}
	if errorType != "" && c.containsCredential(content) {
		content = nil
	}
	headers := make(http.Header)
	for name, values := range response.Header {
		if name == "Set-Cookie" || reservedHeader(name) {
			continue
		}
		for _, value := range values {
			if !c.containsCredential([]byte(value)) {
				headers.Add(name, value)
			}
		}
	}
	return abi.HTTPResponse{Status: response.StatusCode, Headers: headers, Body: content}, nil
}

func (c *httpConnection) containsCredential(body []byte) bool {
	for _, secret := range c.secrets {
		encoded, _ := json.Marshal(secret)
		normalized := strings.Join(strings.Fields(secret), " ")
		if bytes.Contains(body, []byte(secret)) || bytes.Contains(body, encoded[1:len(encoded)-1]) ||
			normalized != "" && bytes.Contains(body, []byte(normalized)) {
			return true
		}
	}
	return false
}

func upstreamFailure(ctx context.Context, err error) *connector.Error {
	var timeout net.Error
	switch {
	case errors.Is(err, connector.ErrUnavailable):
		// Host-side admission or pool closure. No network request was made.
		return &connector.Error{Kind: connector.ErrUnavailable, Code: "local_unavailable"}
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return &connector.Error{Kind: connector.ErrTimeout, Code: "timeout", Cause: context.DeadlineExceeded}
	case errors.Is(ctx.Err(), context.Canceled), errors.Is(err, context.Canceled):
		return &connector.Error{Kind: connector.ErrUnavailable, Code: "canceled", Cause: context.Canceled}
	case errors.As(err, &timeout) && timeout.Timeout():
		return &connector.Error{Kind: connector.ErrTimeout, Code: "timeout"}
	}
	var verify *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	if errors.As(err, &verify) || errors.As(err, &record) {
		return &connector.Error{Kind: connector.ErrTLS, Code: "tls_failure"}
	}
	return &connector.Error{Kind: connector.ErrUnavailable, Code: "unavailable"}
}
