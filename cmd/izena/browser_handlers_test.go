package main

import (
	"net/url"
	"testing"
)

func TestPasswordChangeRedirectPreservesReturnPath(t *testing.T) {
	redirect := passwordChangeRedirectPath("/environments/environment-a/access#users")
	parsed, err := url.Parse(redirect)
	if err != nil {
		t.Fatalf("passwordChangeRedirectPath() produced invalid URL: %v", err)
	}
	if got, want := parsed.Path, "/session/password-change"; got != want {
		t.Fatalf("redirect path = %q, want %q", got, want)
	}
	if got, want := parsed.Query().Get("redirect"), "/environments/environment-a/access#users"; got != want {
		t.Fatalf("redirect server = %q, want %q", got, want)
	}
}
