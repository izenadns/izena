package dex

import (
	"embed"
	"html/template"
	"io/fs"
	"net/http"

	dexweb "github.com/dexidp/dex/web"
)

// Dex serves the same-origin browser initializer. The only allowed inline
// script holds the password submit lock through native form navigation.
const loginPolicy = "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; style-src 'self'; img-src 'self'; font-src 'self'; " +
	"connect-src 'self'; script-src 'self' 'sha256-jmk3P2gnBTbuauwfDpaQRRWE4+KdxAaw0L7sPu6eM1c='"

//go:embed web
var webAssets embed.FS

var errorPage = template.Must(template.New("error").Funcs(template.FuncMap{
	"issuer": func() string { return "Izena" },
}).ParseFS(webAssets, "web/templates/header.html", "web/templates/error.html", "web/templates/footer.html"))

// LoginError uses the same recovery page before a sign-in reaches Dex.
// These endpoints are full-page browser navigations, including form posts.
func LoginError(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", loginPolicy)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(status)
	_ = errorPage.ExecuteTemplate(w, "error.html", struct{ ErrType string }{http.StatusText(status)})
}

type issuerWebAssets struct{}

func (issuerWebAssets) Open(name string) (fs.File, error) {
	// Dex enumerates all required templates in the upstream directory and
	// reads local template and stylesheet overrides by name.
	if name != "templates" {
		if file, err := webAssets.Open("web/" + name); err == nil {
			return file, nil
		}
	}
	return dexweb.FS().Open(name)
}
