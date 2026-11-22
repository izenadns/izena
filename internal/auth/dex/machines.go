package dex

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/dexidp/dex/server/introspection"
	"github.com/dexidp/dex/server/tokens"
	dexstorage "github.com/dexidp/dex/storage"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/secrets"
	"github.com/izenadns/izena/internal/serviceaccount"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

const machineClientPrefix = "izena-machine-"

func newMachineClient(id uuid.UUID, secret string) dexstorage.Client {
	return dexstorage.Client{
		ID:            machineClientPrefix + id.String(),
		Name:          "Izena API credential",
		LogoURL:       clientLogoURL,
		Secret:        secret,
		RedirectURIs:  []string{},
		SSOSharedWith: []string{},
	}
}

// EnsureMachineCredential provisions an operator-supplied client secret during
// initial bootstrap. An existing client must match; startup never rotates it.
func (r *Runtime) EnsureMachineCredential(ctx context.Context, id uuid.UUID, secret []byte) error {
	if id == uuid.Nil || len(secret) < 32 || !r.ready() {
		return ErrIssuerUnavailable
	}
	store, err := r.storage.storeBackend()
	if err != nil {
		return ErrIssuerUnavailable
	}
	client := newMachineClient(id, string(secret))
	existing, err := store.GetClient(ctx, client.ID)
	if err == nil {
		if subtle.ConstantTimeCompare([]byte(existing.Secret), secret) != 1 || !isMachineClient(existing) {
			return ErrInvalidIdentity
		}
		return nil
	}
	if !errors.Is(err, dexstorage.ErrNotFound) {
		return ErrIssuerUnavailable
	}
	if err := store.CreateClient(ctx, client); err != nil {
		return ErrIssuerUnavailable
	}
	return nil
}

func (r *Runtime) MachineCredentialExists(ctx context.Context, id uuid.UUID) (bool, error) {
	store, err := r.storage.storeBackend()
	if err != nil {
		return false, ErrIssuerUnavailable
	}
	client, err := store.GetClient(ctx, machineClientPrefix+id.String())
	if errors.Is(err, dexstorage.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, ErrIssuerUnavailable
	}
	return isMachineClient(client), nil
}

func isMachineClient(client dexstorage.Client) bool {
	return !client.Public && len(client.RedirectURIs) == 0 && len(client.SSOSharedWith) == 0
}

func (r *Runtime) CreateMachineCredential(ctx context.Context, id uuid.UUID) (serviceaccount.MachineCredential, error) {
	var result serviceaccount.MachineCredential
	if id == uuid.Nil || !r.ready() {
		return result, ErrIssuerUnavailable
	}
	store, err := r.storage.storeBackend()
	if err != nil {
		return result, ErrIssuerUnavailable
	}
	httpClient, err := r.backchannelClient()
	if err != nil {
		return result, err
	}
	client := newMachineClient(id, rand.Text())
	if err := store.CreateClient(ctx, client); err != nil {
		return result, ErrIssuerUnavailable
	}
	tokenURL := r.IssuerURL() + "/token"
	config := clientcredentials.Config{
		ClientID: client.ID, ClientSecret: client.Secret, TokenURL: tokenURL,
		Scopes: []string{"openid"}, AuthStyle: oauth2.AuthStyleInHeader,
	}
	issued, err := config.Token(context.WithValue(ctx, oauth2.HTTPClient, httpClient))
	if err != nil {
		return result, ErrIssuerUnavailable
	}
	return serviceaccount.MachineCredential{ClientID: client.ID, ClientSecret: secrets.NewSecret([]byte(client.Secret)), TokenEndpoint: tokenURL, AccessToken: secrets.NewSecret([]byte(issued.AccessToken))}, nil
}

func (r *Runtime) RevokeMachineCredential(ctx context.Context, id uuid.UUID) error {
	store, err := r.storage.storeBackend()
	if err != nil {
		return ErrIssuerUnavailable
	}
	if err := store.DeleteClient(ctx, machineClientPrefix+id.String()); err != nil && !errors.Is(err, dexstorage.ErrNotFound) {
		return ErrIssuerUnavailable
	}
	return nil
}

func (r *Runtime) MachineTokenID(ctx context.Context, raw string) (uuid.UUID, error) {
	if raw == "" || len(raw) > 16<<10 {
		return uuid.Nil, serviceaccount.ErrBearerAuthentication
	}
	client, err := r.backchannelClient()
	if err != nil {
		return uuid.Nil, serviceaccount.ErrBearerUnavailable
	}
	issuer := r.IssuerURL()
	tokenType := introspection.AccessToken.String()
	var status machineTokenStatus
	// Ask Dex on every request; never cache a successful authentication decision.
	err = r.withClientSecret(func(secret []byte) error {
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, issuer+"/token/introspect", strings.NewReader(url.Values{"token": {raw}, "token_type_hint": {tokenType}}.Encode())) //nolint:gosec // validated issuer; transport permits only exact embedded Dex endpoints
		if err != nil {
			return err
		}
		request.SetBasicAuth(clientID, string(secret))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response, err := client.Do(request) //nolint:gosec // origin-checked in-process Dex backchannel, not a network transport
		if err != nil {
			return err
		}
		defer func() { _ = response.Body.Close() }()
		if response.StatusCode != http.StatusOK {
			return serviceaccount.ErrBearerUnavailable
		}
		return json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(&status)
	})
	if err != nil {
		return uuid.Nil, serviceaccount.ErrBearerUnavailable
	}
	idText, machineClient := strings.CutPrefix(status.ClientID, machineClientPrefix)
	if !status.Active || status.Issuer != issuer || status.Use != tokenType || !machineClient ||
		status.Extra.FederatedClaims != nil || status.Extra.SessionID != "" {
		return uuid.Nil, serviceaccount.ErrBearerAuthentication
	}
	// Embedded Dex encodes one audience as a string and multiple audiences as an array.
	var audience string
	if json.Unmarshal(status.Audience, &audience) != nil || audience != status.ClientID {
		return uuid.Nil, serviceaccount.ErrBearerAuthentication
	}
	id, err := uuid.Parse(idText)
	if err != nil || id == uuid.Nil {
		return uuid.Nil, serviceaccount.ErrBearerAuthentication
	}
	subject, err := tokens.GenSubject(status.ClientID, "")
	if err != nil || subject != status.Subject {
		return uuid.Nil, serviceaccount.ErrBearerAuthentication
	}
	return id, nil
}

var ErrInvalidIdentity = errors.New("invalid identity")

// machineTokenStatus is the private Dex introspection wire response.
type machineTokenStatus struct {
	Active   bool            `json:"active"`
	Issuer   string          `json:"iss"`
	Subject  string          `json:"sub"`
	ClientID string          `json:"client_id"`
	Audience json.RawMessage `json:"aud"`
	Use      string          `json:"token_use"`
	Extra    struct {
		SessionID       string    `json:"sid"`
		FederatedClaims *struct{} `json:"federated_claims"`
	} `json:"ext"`
}
