package connector

import (
	"embed"
	"io/fs"
	"path"
)

//go:embed assets
var bundle embed.FS

type bundledArtifact struct {
	name string
	wasm []byte
}

func loadBundle() ([]bundledArtifact, error) {
	files, err := fs.Glob(bundle, "assets/build/*.wasm")
	if err != nil {
		return nil, err
	}

	artifacts := make([]bundledArtifact, 0, len(files))
	for _, file := range files {
		wasm, err := bundle.ReadFile(file)
		if err != nil {
			return nil, err
		}
		artifacts = append(artifacts, bundledArtifact{name: path.Base(file), wasm: wasm})
	}
	return artifacts, nil
}
