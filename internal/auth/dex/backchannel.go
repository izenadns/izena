package dex

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

var errBackchannel = errors.New("embedded Dex backchannel request failed")

const (
	backchannelRequestLimit  = 64 << 10
	backchannelResponseLimit = 1 << 20
)

// backchannelClient dispatches only discovery, token, introspection and signing-key requests
// directly to this replica's embedded issuer. It never opens a socket or falls
// back to an external transport. Public issuer URLs and JWT verification remain
// unchanged; this is not a TLS verification bypass for network requests.
func (r *Runtime) backchannelClient() (*http.Client, error) {
	if r == nil || r.backchannel == nil {
		return nil, ErrIssuerUnavailable
	}
	return r.backchannel, nil
}

func newBackchannelClient(issuer string, handler func() (http.Handler, error)) (*http.Client, error) {
	parsed, err := url.Parse(issuer)
	if err != nil || handler == nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return nil, ErrInvalidPublicURL
	}
	return &http.Client{
		Transport: &backchannelTransport{origin: parsed, handler: handler},
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

type backchannelTransport struct {
	origin  *url.URL
	handler func() (http.Handler, error)
}

func (t *backchannelTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Body != nil {
		defer func() { _ = request.Body.Close() }()
	}
	if err := request.Context().Err(); err != nil {
		return nil, err
	}
	u := request.URL
	if u == nil || u.Scheme != t.origin.Scheme || u.Host != t.origin.Host || u.User != nil || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, errBackchannel
	}
	allowed := request.Method == http.MethodGet && (u.Path == "/.well-known/openid-configuration" || u.Path == "/keys") || request.Method == http.MethodPost && (u.Path == "/token" || u.Path == "/token/introspect")
	if !allowed || request.ContentLength > backchannelRequestLimit {
		return nil, errBackchannel
	}
	handler, err := t.handler()
	if err != nil {
		return nil, ErrIssuerUnavailable
	}
	local := request.Clone(request.Context())
	local.Host, local.RequestURI, local.RemoteAddr = u.Host, u.RequestURI(), "127.0.0.1:0"
	if request.Body != nil {
		body, err := io.ReadAll(io.LimitReader(request.Body, backchannelRequestLimit+1))
		if err != nil || len(body) > backchannelRequestLimit {
			return nil, errBackchannel
		}
		local.Body = io.NopCloser(bytes.NewReader(body))
		defer func() { _ = local.Body.Close() }()
	}
	writer := &backchannelResponse{header: make(http.Header)}
	handler.ServeHTTP(writer, local)
	if err := request.Context().Err(); err != nil {
		return nil, err
	}
	if writer.overflow {
		return nil, errBackchannel
	}
	status := writer.status
	if status == 0 {
		status = http.StatusOK
	}
	return &http.Response{
		StatusCode: status, Status: strconv.Itoa(status) + " " + http.StatusText(status),
		Header: writer.header.Clone(), Body: io.NopCloser(bytes.NewReader(writer.body.Bytes())),
		ContentLength: int64(writer.body.Len()), Request: request,
	}, nil
}

type backchannelResponse struct {
	header   http.Header
	body     bytes.Buffer
	status   int
	overflow bool
}

func (w *backchannelResponse) Header() http.Header { return w.header }

func (w *backchannelResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *backchannelResponse) Write(value []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.overflow || len(value) > backchannelResponseLimit-w.body.Len() {
		w.overflow = true
		return 0, errBackchannel
	}
	return w.body.Write(value)
}
