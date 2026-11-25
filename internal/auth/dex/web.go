package dex

import (
	"embed"
	"io/fs"

	dexweb "github.com/dexidp/dex/web"
)

//go:embed web
var dexWebAssets embed.FS

type issuerWebAssets struct{}

func (issuerWebAssets) Open(name string) (fs.File, error) {
	// Dex enumerates the complete upstream template set and opens our overrides by name.
	if name != "templates" {
		if file, err := dexWebAssets.Open("web/" + name); err == nil {
			return file, nil
		}
	}
	return dexweb.FS().Open(name)
}
