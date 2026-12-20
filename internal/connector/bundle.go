package connector

import (
	"embed"
	"io/fs"
)

//go:embed assets
var bundle embed.FS

// Bundled loads the reactors included in the executable.
func Bundled(options HTTPOptions) ([]*Provider, error) {
	files, err := fs.Glob(bundle, "assets/build/*.wasm")
	if err != nil {
		return nil, err
	}

	providers := make([]*Provider, 0, len(files))
	for _, file := range files {
		wasm, err := bundle.ReadFile(file)
		if err != nil {
			return nil, err
		}
		providers = append(providers, NewProvider(wasm, options))
	}
	return providers, nil
}
