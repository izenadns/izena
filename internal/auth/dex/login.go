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
	"github.com/dexidp/dex/server/tokens"
	dexstorage "github.com/dexidp/dex/storage"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/identity"
)

// passwordLogin lets the native Dex form try the enabled password connectors.
func (i *Runtime) passwordLogin(dex http.Handler, passwords []string, requireFresh bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		path, prefix := strings.CutPrefix(r.URL.Path, "/auth/")
		authorize := r.URL.Path == "/auth"
		if authorize || prefix && !strings.Contains(path, "/") {
			if err := r.ParseForm(); err != nil || slices.Contains(strings.Fields(r.Form.Get("scope")), tokens.ScopeOfflineAccess) {
				http.Error(w, "Invalid sign-in request.", http.StatusBadRequest)
				return
			}
			// The browser carries the OAuth request. Require Dex's reauthentication
			// option on entry and let Dex validate its own continuation.
			if requireFresh && (r.Method != http.MethodGet || (!authorize || r.Form.Get("req") == "") && r.Form.Get("max_age") != "0") {
				http.Error(w, "Sign-in requires a fresh authentication.", http.StatusBadRequest)
				return
			}
		}
		connector, suffix := strings.CutSuffix(path, "/login")
		if r.Method != http.MethodPost || !prefix || !suffix || connector == "" || strings.Contains(connector, "/") {
			dex.ServeHTTP(w, r)
			return
		}

		if !slices.Contains(passwords, connector) {
			http.Error(w, "Sign-in method is unavailable.", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Invalid sign-in form.", http.StatusBadRequest)
			return
		}

		i.tryPasswordProviders(w, r, dex, connector, passwords)
	}
}

func (i *Runtime) tryPasswordProviders(w http.ResponseWriter, r *http.Request, dex http.Handler, original string, passwords []string) {
	state := r.URL.Query().Get("state")
	var result *httptest.ResponseRecorder
	for _, id := range passwords {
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
				http.Error(w, "Sign-in is temporarily unavailable.", http.StatusServiceUnavailable)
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
		if id == original {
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
