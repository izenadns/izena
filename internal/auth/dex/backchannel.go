package dex

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing/iotest"
	"time"
)

const (
	dexTokenPath             = "/token"
	dexIntrospectionPath     = "/token/introspect"
	dexTokenInputLimit       = 16 << 10
	backchannelResponseLimit = 1 << 20
	backchannelTimeout       = 10 * time.Second
)

// Call Dex's mounted endpoint with an already parsed form.
func postDex(ctx context.Context, handler http.Handler, path string, form url.Values, result any) bool {
	if ctx.Err() != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, backchannelTimeout)
	defer cancel()
	request := httptest.NewRequestWithContext(ctx, http.MethodPost, path, nil)
	request.PostForm, request.Form = form, form
	response := httptest.NewRecorder()
	body := iotest.TruncateWriter(response, backchannelResponseLimit+1)
	handler.ServeHTTP(boundedResponseWriter{ResponseWriter: response, body: body}, request)
	return ctx.Err() == nil && response.Body.Len() <= backchannelResponseLimit && response.Code == http.StatusOK && json.Unmarshal(response.Body.Bytes(), result) == nil
}

type boundedResponseWriter struct {
	http.ResponseWriter
	body io.Writer
}

func (w boundedResponseWriter) Write(value []byte) (int, error) {
	return w.body.Write(value)
}
