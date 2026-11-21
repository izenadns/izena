// Package connectortest builds a provider-neutral reactor for host tests.
package connectortest

import (
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

//go:embed testdata/fixture.go
var fixtureSource []byte

var build = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "izena-connector-test-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	source, artifact := filepath.Join(dir, "fixture.go"), filepath.Join(dir, "fixture.wasm")
	if err := root.WriteFile("fixture.go", fixtureSource, 0600); err != nil {
		return nil, err
	}
	cmd := exec.Command("go", "build", "-trimpath", "-buildmode=c-shared", "-o", artifact, source) //nolint:gosec // Arguments are fixed names in the test's temporary directory.
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	if output, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("build connector fixture: %w\n%s", err, output)
	}
	return root.ReadFile("fixture.wasm")
})

func Wasm(t testing.TB) []byte {
	t.Helper()
	wasm, err := build()
	if err != nil {
		t.Fatal(err)
	}
	return wasm
}
