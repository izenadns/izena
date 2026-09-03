// Package api exposes the authoritative OpenAPI document to the HTTP
// transport. Keeping the embedded bytes next to the source contract ensures
// request validation cannot drift from the generated handlers.
package api

import _ "embed"

//go:embed openapi.yaml
var openAPISpec []byte

// Spec returns a copy of the authoritative public API contract.
//
// Callers receive a copy so validation setup cannot mutate the embedded
// contract shared by later server instances or tests.
func Spec() []byte {
	return append([]byte(nil), openAPISpec...)
}
