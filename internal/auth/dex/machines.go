package dex

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/url"
	"strings"

	dexapi "github.com/dexidp/dex/api/v2"
	"github.com/dexidp/dex/server/introspection"
	dexoauth "github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/tokens"
	dexstorage "github.com/dexidp/dex/storage"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/secrets"
	"github.com/izenadns/izena/internal/serviceaccount"
)

const machineClientPrefix = "izena-machine-"

// Only bootstrap may reuse an existing client.
func (i *runningIssuer) createMachineClient(ctx context.Context, id uuid.UUID, secret string) (*dexapi.Client, error) {
	if i == nil || id == uuid.Nil {
		return nil, ErrIssuerUnavailable
	}
	client := &dexapi.Client{Id: machineClientPrefix + id.String(), Name: "Izena API credential", LogoUrl: clientLogoURL, Secret: secret}
	switch created, err := i.clients.CreateClient(ctx, &dexapi.CreateClientReq{Client: client}); {
	case err != nil || created.GetAlreadyExists() && secret == "":
		return nil, ErrIssuerUnavailable
	case !created.GetAlreadyExists():
		return created.GetClient(), nil
	}
	existing, err := i.clients.GetClient(ctx, &dexapi.GetClientReq{Id: client.Id})
	if err != nil || !isMachineClient(existing.GetClient()) || subtle.ConstantTimeCompare([]byte(existing.GetClient().GetSecret()), []byte(secret)) != 1 {
		return nil, ErrIssuerUnavailable
	}
	return client, nil
}

// EnsureMachineCredential provisions the operator's bootstrap secret.
func (r *Runtime) EnsureMachineCredential(ctx context.Context, id uuid.UUID, secret []byte) error {
	if len(secret) < 32 {
		return ErrIssuerUnavailable
	}
	_, err := r.currentIssuer().createMachineClient(ctx, id, string(secret))
	return err
}

func (r *Runtime) MachineCredentialExists(ctx context.Context, id uuid.UUID) (bool, error) {
	current := r.currentIssuer()
	if current == nil {
		return false, ErrIssuerUnavailable
	}
	client, err := current.clients.GetClient(ctx, &dexapi.GetClientReq{Id: machineClientPrefix + id.String()})
	if err != nil && !errors.Is(err, dexstorage.ErrNotFound) {
		return false, ErrIssuerUnavailable
	}
	return isMachineClient(client.GetClient()), nil
}

func isMachineClient(client *dexapi.Client) bool {
	return client != nil && !client.Public && len(client.RedirectUris) == 0 && len(client.SsoSharedWith) == 0
}

func (r *Runtime) CreateMachineCredential(ctx context.Context, id uuid.UUID) (serviceaccount.MachineCredential, error) {
	current := r.currentIssuer()
	client, err := current.createMachineClient(ctx, id, "")
	if err != nil {
		return serviceaccount.MachineCredential{}, err
	}
	var issued tokens.Response
	if !postDex(ctx, current.server, dexTokenPath, url.Values{
		"grant_type": {dexoauth.GrantTypeClientCredentials},
		"client_id":  {client.Id}, "client_secret": {client.Secret},
	}, &issued) || issued.AccessToken == "" {
		return serviceaccount.MachineCredential{}, ErrIssuerUnavailable
	}
	return serviceaccount.MachineCredential{
		ClientID: client.Id, ClientSecret: secrets.NewSecret([]byte(client.Secret)),
		TokenEndpoint: current.client.Endpoint.TokenURL, AccessToken: secrets.NewSecret([]byte(issued.AccessToken)),
	}, nil
}

func (r *Runtime) RevokeMachineCredential(ctx context.Context, id uuid.UUID) error {
	current := r.currentIssuer()
	if current == nil {
		return ErrIssuerUnavailable
	}
	_, err := current.clients.DeleteClient(ctx, &dexapi.DeleteClientReq{Id: machineClientPrefix + id.String()})
	return dexLifecycleError(ErrIssuerUnavailable, err)
}

// Dex reports both missing clients and storage failures as HTTP 500 during
// introspection. Preserve a confirmed missing client for the in-process caller
// so revocation rejects the bearer without reporting a service outage.
type machineLookupKey struct{}

func (s issuerStorage) GetClient(ctx context.Context, id string) (dexstorage.Client, error) {
	client, err := s.Storage.GetClient(ctx, id)
	if errors.Is(err, dexstorage.ErrNotFound) && strings.HasPrefix(id, machineClientPrefix) {
		if missing, ok := ctx.Value(machineLookupKey{}).(*bool); ok {
			*missing = true
		}
	}
	return client, err
}

func (r *Runtime) MachineTokenID(ctx context.Context, raw string) (uuid.UUID, error) {
	if raw == "" || len(raw) > dexTokenInputLimit {
		return uuid.Nil, serviceaccount.ErrBearerAuthentication
	}
	current := r.currentIssuer()
	if current == nil {
		return uuid.Nil, serviceaccount.ErrBearerUnavailable
	}
	var status struct {
		introspection.Introspection
		Audience any `json:"aud"`
	}
	// Dex checks the token and its client on every request.
	var missing bool
	ctx = context.WithValue(ctx, machineLookupKey{}, &missing)
	if !postDex(ctx, current.server, dexIntrospectionPath, url.Values{"token": {raw}}, &status) {
		if missing && ctx.Err() == nil {
			return uuid.Nil, serviceaccount.ErrBearerAuthentication
		}
		return uuid.Nil, serviceaccount.ErrBearerUnavailable
	}
	idText, machineClient := strings.CutPrefix(status.ClientID, machineClientPrefix)
	if !status.Active || status.TokenUse != introspection.AccessToken.String() || !machineClient || status.Audience != status.ClientID {
		return uuid.Nil, serviceaccount.ErrBearerAuthentication
	}
	id, err := uuid.Parse(idText)
	if err != nil || id == uuid.Nil {
		return uuid.Nil, serviceaccount.ErrBearerAuthentication
	}
	// Dex gives client credentials an empty connector in the signed subject.
	subject, err := tokens.GenSubject(status.ClientID, "")
	if err != nil || subject != status.Subject {
		return uuid.Nil, serviceaccount.ErrBearerAuthentication
	}
	return id, nil
}
