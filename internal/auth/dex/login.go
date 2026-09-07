package dex

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dexidp/dex/connector"
	dexserver "github.com/dexidp/dex/server"
	dexconnectors "github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/server/tokens"
	dexstorage "github.com/dexidp/dex/storage"
)

const maxCredentialFormBytes = 64 << 10

// handleCredentialLogin keeps the public login page provider-neutral. Dex
// still owns the authorization request and the normal password-login handler;
// this wrapper only resolves the configured password source before letting
// Dex complete the successful login through its ordinary flow.
func (i *Runtime) handleCredentialLogin(writer http.ResponseWriter, request *http.Request, server *dexserver.Server) bool {
	if request.Method == http.MethodGet && request.URL.Path == "/auth" && request.URL.Query().Get("connector_id") == "" && !hasPromptNone(request.URL.Query().Get("prompt")) {
		if id := i.firstAllowedPasswordConnector(request); id != "" {
			loginURL := url.URL{Path: "/auth/" + id, RawQuery: request.URL.RawQuery}
			http.Redirect(writer, request, loginURL.String(), http.StatusFound)
			return true
		}
	}
	startConnectorID := passwordLoginConnector(request)
	if startConnectorID == "" {
		return false
	}
	providers := i.passwordProviders()
	configured := false
	for _, provider := range providers {
		if provider.ID == startConnectorID {
			configured = true
			break
		}
	}
	if !configured && startConnectorID != dexconnectors.LocalConnector {
		return false
	}

	writer.Header().Set("Cache-Control", "no-store")
	request.Body = http.MaxBytesReader(writer, request.Body, maxCredentialFormBytes)
	if err := request.ParseForm(); err != nil {
		return false
	}
	// Dex may retain a local auth request after local sign-in is disabled.
	// Consume its bounded form before the handler takes the reset lock, while
	// leaving disabled connectors out of provider selection.
	if !configured {
		return false
	}
	authID := request.Form.Get("state")
	if authID == "" {
		return false
	}
	if len(providers) == 1 {
		return false
	}

	store, err := i.storage.storeBackend()
	if err != nil {
		http.Error(writer, "Sign-in is temporarily unavailable.", http.StatusServiceUnavailable)
		return true
	}
	authRequest, err := store.GetAuthRequest(request.Context(), authID)
	if err != nil || authRequest.ConnectorID != startConnectorID || !authRequest.Expiry.After(time.Now()) {
		return false
	}
	client, err := store.GetClient(request.Context(), authRequest.ClientID)
	if err != nil || !dexconnectors.ConnectorAllowed(client.AllowedConnectors, startConnectorID) {
		return false
	}

	cache := server.Connectors()
	email, password := request.Form.Get("login"), request.Form.Get("password")
	for _, provider := range providers {
		id := provider.ID
		if !dexconnectors.ConnectorAllowed(client.AllowedConnectors, id) {
			continue
		}
		cached, err := cache.Get(request.Context(), id)
		if err != nil {
			http.Error(writer, "Sign-in is temporarily unavailable.", http.StatusServiceUnavailable)
			return true
		}
		passwordConnector, ok := cached.Connector.(connector.PasswordConnector)
		if !ok {
			continue
		}
		_, valid, err := passwordConnector.Login(request.Context(), tokens.ParseScopes(authRequest.Scopes), email, password)
		if err != nil {
			http.Error(writer, "Sign-in is temporarily unavailable.", http.StatusServiceUnavailable)
			return true
		}
		if !valid {
			continue
		}
		if id != startConnectorID {
			if err := store.UpdateAuthRequest(request.Context(), authID, func(current dexstorage.AuthRequest) (dexstorage.AuthRequest, error) {
				if current.ConnectorID != startConnectorID || current.ClientID != authRequest.ClientID || !current.Expiry.After(time.Now()) {
					return current, dexstorage.ErrNotFound
				}
				current.ConnectorID = id
				return current, nil
			}); err != nil {
				http.Error(writer, "Sign-in is temporarily unavailable.", http.StatusServiceUnavailable)
				return true
			}
			request.URL.Path = "/auth/" + id + "/login"
			request.RequestURI = ""
		}
		return false
	}
	// Leave invalid credentials to Dex's regular handler so it can render the
	// same generic error and retain its standard rate-limited login behavior.
	return false
}

func hasPromptNone(prompt string) bool {
	for _, value := range strings.Fields(prompt) {
		if value == "none" {
			return true
		}
	}
	return false
}

func (i *Runtime) firstAllowedPasswordConnector(request *http.Request) string {
	store, err := i.storage.storeBackend()
	if err != nil {
		return ""
	}
	client, err := store.GetClient(request.Context(), request.URL.Query().Get("client_id"))
	if err != nil {
		return ""
	}
	for _, provider := range i.passwordProviders() {
		if dexconnectors.ConnectorAllowed(client.AllowedConnectors, provider.ID) {
			return provider.ID
		}
	}
	return ""
}

func passwordLoginConnector(request *http.Request) string {
	if request.Method != http.MethodPost {
		return ""
	}
	parts := strings.Split(strings.Trim(request.URL.Path, "/"), "/")
	if len(parts) == 3 && parts[0] == "auth" && parts[2] == "login" {
		return parts[1]
	}
	return ""
}
