package dex

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestEmbeddedBackchannelRejectsRedirects(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != dexTokenPath || r.PostFormValue("grant_type") != "authorization_code" {
			t.Error("unexpected local Dex request")
		}
		w.Header().Set("Location", "https://outside.example.test/token")
		w.WriteHeader(http.StatusTemporaryRedirect)
		_, _ = io.WriteString(w, "true")
	})
	var result bool
	if postDex(t.Context(), handler, dexTokenPath, url.Values{"grant_type": {"authorization_code"}}, &result) {
		t.Fatal("embedded Dex redirect was treated as success")
	}
}

func TestEmbeddedBackchannelBoundsResponsesAndObservesCancellation(t *testing.T) {
	oversized := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat(" ", backchannelResponseLimit)+"true")
	})
	var result bool
	if postDex(t.Context(), oversized, dexIntrospectionPath, nil, &result) {
		t.Fatal("oversized embedded response was accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cancel()
		<-r.Context().Done()
		_, _ = io.WriteString(w, "true")
	})
	if postDex(ctx, handler, dexTokenPath, nil, &result) {
		t.Fatal("in-flight embedded handler did not observe request cancellation")
	}
}
