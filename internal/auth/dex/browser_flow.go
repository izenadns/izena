package dex

import (
	"bytes"
	"html/template"
	"net/http"
	"strings"
)

// The initialization surface reuses the issuer's actual frame and assets. No
// authentication transaction exists until the browser has coordinated its cookie.
var browserFlowTemplate = template.Must(template.New("browser_flow.html").Funcs(template.FuncMap{
	"issuer": func() string { return "Izena" },
	"url":    func(_ string, name string) string { return "/" + strings.TrimPrefix(name, "/") },
}).ParseFS(dexWebFS, "templates/header.html", "templates/browser_flow.html", "templates/footer.html"))

func ServeBrowserFlowInitialization(writer http.ResponseWriter, _ *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	var document bytes.Buffer
	if err := browserFlowTemplate.ExecuteTemplate(&document, "browser_flow.html", struct{ ReqPath string }{}); err != nil {
		http.Error(writer, "Sign-in is temporarily unavailable.", http.StatusInternalServerError)
		return
	}
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = writer.Write(document.Bytes())
}
