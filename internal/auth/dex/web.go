package dex

import (
	"embed"
	"errors"
	"io/fs"
	"sort"

	dexweb "github.com/dexidp/dex/web"
)

//go:embed web
var dexWebAssets embed.FS

var dexWebFS = func() fs.FS {
	webFS, err := fs.Sub(dexWebAssets, "web")
	if err != nil {
		panic("embed Dex web assets: " + err.Error())
	}
	return issuerWebAssets{custom: webFS, defaults: dexweb.FS()}
}()

// Use Izena's themed pages alongside the upstream templates Dex requires at
// startup, including those for features this application does not enable.
type issuerWebAssets struct {
	custom   fs.FS
	defaults fs.FS
}

func (assets issuerWebAssets) Open(name string) (fs.File, error) {
	file, err := assets.custom.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return assets.defaults.Open(name)
	}
	return file, err
}

func (assets issuerWebAssets) ReadDir(name string) ([]fs.DirEntry, error) {
	custom, err := fs.ReadDir(assets.custom, name)
	if errors.Is(err, fs.ErrNotExist) {
		return fs.ReadDir(assets.defaults, name)
	}
	if err != nil {
		return nil, err
	}
	defaults, err := fs.ReadDir(assets.defaults, name)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	byName := make(map[string]fs.DirEntry, len(custom)+len(defaults))
	for _, entry := range defaults {
		byName[entry.Name()] = entry
	}
	for _, entry := range custom {
		byName[entry.Name()] = entry
	}
	entries := make([]fs.DirEntry, 0, len(byName))
	for _, entry := range byName {
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(left, right int) bool { return entries[left].Name() < entries[right].Name() })
	return entries, nil
}
