package dex

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"time"

	dexconnectors "github.com/dexidp/dex/server/connectors"
	dexstorage "github.com/dexidp/dex/storage"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/identity"
)

// Handler exposes interactive sign-in, discovery and the OAuth token endpoints.
// Dex administration stays inside the process.
func (i *Runtime) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r := i.currentIssuer()
		if r == nil {
			LoginError(w, http.StatusServiceUnavailable)
			return
		}
		switch req.Method + " " + req.URL.Path {
		case "GET /auth", "GET /auth/local", "GET /auth/ldap", "GET /auth/oidc":
			q := req.URL.Query()
			if req.URL.Path == "/auth" {
				// Dex validates a continuation against the stored request.
				if q.Get("req") != "" {
					break
				}
			} else if !slices.Contains(r.providers, strings.TrimPrefix(req.URL.Path, "/auth/")) {
				http.NotFound(w, req)
				return
			}
			// Dex sets select_account in the password form's link to OIDC.
			prompt := q.Get("prompt")
			validPrompt := prompt == "" || req.URL.Path == "/auth/oidc" && prompt == "select_account"
			if q.Get("client_id") != clientID ||
				q.Get("scope") != strings.Join(r.client.Scopes, " ") || !validPrompt ||
				q.Get("approval_prompt") != "" ||
				len(i.DirectoryGroupProviders()) != 0 && q.Get("max_age") != "0" {
				LoginError(w, http.StatusBadRequest)
				return
			}
		case "GET /callback":
			if !slices.Contains(r.providers, "oidc") {
				http.NotFound(w, req)
				return
			}
		case "GET /auth/local/login", "POST /auth/local/login", "GET /auth/ldap/login", "POST /auth/ldap/login":
			connector := strings.TrimSuffix(strings.TrimPrefix(req.URL.Path, "/auth/"), "/login")
			if !slices.Contains(r.passwordConnectors, connector) {
				LoginError(w, http.StatusForbidden)
				return
			}
			query := req.URL.Query()
			if query.Has("login") || query.Has("password") || query.Has("remember_me") {
				LoginError(w, http.StatusBadRequest)
				return
			}
			if req.Method == http.MethodPost {
				req.Body = http.MaxBytesReader(w, req.Body, 64<<10)
				// Passwords must fit bcrypt's 72-byte input limit. Keep the
				// session cookie scoped to the current browser session.
				err := req.ParseForm()
				passwordLength := len(req.PostForm.Get("password"))
				if err != nil || req.PostForm.Get("login") == "" || passwordLength == 0 || passwordLength > 72 && !slices.Contains(r.passwordConnectors, "ldap") || req.PostForm.Has("remember_me") {
					LoginError(w, http.StatusBadRequest)
					return
				}
				i.tryPasswordProviders(w, req, r.server, connector, r.passwordConnectors)
				return
			}
		case "POST " + dexTokenPath, "POST " + dexIntrospectionPath, "POST /userinfo", "POST /approval", "POST /logout":
			w.Header().Set("Cache-Control", "no-store")
			req.Body = http.MaxBytesReader(w, req.Body, 64<<10)
		case "GET /.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(r.discovery)
			return
		case "GET /keys", "GET /userinfo", "GET /approval", "GET /logout", "GET /logout/callback", "GET /robots.txt":
		case "GET /", "GET /static/browser-flow.js", "HEAD /static/browser-flow.js",
			"GET /static/main.css", "HEAD /static/main.css", "GET /theme/styles.css", "HEAD /theme/styles.css":
		default:
			http.NotFound(w, req)
			return
		}
		r.server.ServeHTTP(w, req)
	})
}

func (i *Runtime) tryPasswordProviders(w http.ResponseWriter, r *http.Request, dex http.Handler, original string, passwords []string) {
	state := r.URL.Query().Get("state")
	var result *httptest.ResponseRecorder
	for _, id := range passwords {
		// LDAP has its own credential policy. Never verify an oversized
		// password against the local bcrypt store.
		if id == dexconnectors.LocalConnector && len(r.PostForm.Get("password")) > 72 {
			continue
		}
		selected := context.WithValue(r.Context(), passwordSelectionKey{}, &passwordSelection{requestID: state, original: original, selected: id})
		attempt := r.WithContext(selected)
		if id != original {
			target := *r.URL
			target.Path, target.RawPath = "/auth/"+id+"/login", ""
			attempt.URL = &target
		}
		response := httptest.NewRecorder()
		if id == dexconnectors.LocalConnector {
			if err := i.application.Lock(attempt.Context(), func(localContext context.Context) error {
				dex.ServeHTTP(response, attempt.WithContext(localContext))
				return nil
			}); err != nil {
				LoginError(w, http.StatusServiceUnavailable)
				return
			}
		} else {
			dex.ServeHTTP(response, attempt)
		}
		// A rejected password is the only result that tries another connector.
		if response.Code != http.StatusUnauthorized {
			result = response
			break
		}
		if id == original || result == nil {
			result = response
		}
	}
	maps.Copy(w.Header(), result.Header())
	w.WriteHeader(result.Code)
	_, _ = w.Write(result.Body.Bytes())
}

// Scope the provider choice to this internal attempt. Dex commits the selected
// connector with the authenticated claims in a native transaction. The
// pending-state check in that transaction allows only one attempt to commit.
type passwordSelectionKey struct{}
type passwordSelection struct {
	requestID, original, selected string
	committed                     bool
}
type passwordSelectionStorage struct {
	dexstorage.Storage
	userByID func(context.Context, uuid.UUID) (db.UserRecord, error)
}

// Dex reads the local identity before committing the login. Its second read
// after commit belongs to the same password attempt and holds the same lock.
func (s passwordSelectionStorage) GetUserIdentity(ctx context.Context, userID, connectorID string) (dexstorage.UserIdentity, error) {
	choice, _ := ctx.Value(passwordSelectionKey{}).(*passwordSelection)
	if connectorID == dexconnectors.LocalConnector && (choice == nil || !choice.committed) {
		id, err := uuid.Parse(userID)
		if err != nil || id == uuid.Nil {
			return dexstorage.UserIdentity{}, identity.ErrInvalidIdentity
		}
		user, err := s.userByID(ctx, id)
		if err != nil || user.Status != "active" || user.IdentityProvider != connectorID {
			return dexstorage.UserIdentity{}, identity.ErrInvalidIdentity
		}
	}
	return s.Storage.GetUserIdentity(ctx, userID, connectorID)
}

func (s passwordSelectionStorage) GetAuthRequest(ctx context.Context, id string) (dexstorage.AuthRequest, error) {
	request, err := s.Storage.GetAuthRequest(ctx, id)
	if choice, _ := ctx.Value(passwordSelectionKey{}).(*passwordSelection); choice != nil && choice.requestID == id && err == nil && !choice.committed {
		return choice.selectConnector(request)
	}
	return request, err
}

func (s passwordSelectionStorage) UpdateAuthRequest(ctx context.Context, id string, update func(dexstorage.AuthRequest) (dexstorage.AuthRequest, error)) error {
	choice, _ := ctx.Value(passwordSelectionKey{}).(*passwordSelection)
	if choice == nil || choice.requestID != id {
		return s.Storage.UpdateAuthRequest(ctx, id, update)
	}
	err := s.Storage.UpdateAuthRequest(ctx, id, func(request dexstorage.AuthRequest) (dexstorage.AuthRequest, error) {
		request, err := choice.selectConnector(request)
		if err != nil {
			return request, err
		}
		return update(request)
	})
	choice.committed = err == nil
	return err
}

func (c *passwordSelection) selectConnector(request dexstorage.AuthRequest) (dexstorage.AuthRequest, error) {
	if request.ClientID != clientID || request.ConnectorID != c.original || request.LoggedIn || !request.Expiry.After(time.Now()) {
		return request, dexstorage.ErrNotFound
	}
	request.ConnectorID = c.selected
	return request, nil
}
