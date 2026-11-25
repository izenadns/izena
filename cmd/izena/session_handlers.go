package main

import (
	"context"
	"errors"

	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/identity"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

func (h apiHandler) GetSession(ctx context.Context, _ api.GetSessionRequestObject) (api.GetSessionResponseObject, error) {
	browser, ok := session.BrowserSessionFromContext(ctx)
	if !ok {
		return nil, session.ErrUnauthenticated
	}
	passwordPolicy := passwordPolicyResponse(h.passwordPolicy)
	provider := api.IdentityProviderKind(browser.User.IdentityProviderKind)
	enabledProviders := make([]api.IdentityProviderKind, 0, 3)
	for _, kind := range h.users.EnabledProviderKinds() {
		enabledProviders = append(enabledProviders, api.IdentityProviderKind(kind))
	}
	return api.GetSession200JSONResponse(api.Session{
		IdentityProvider:         provider,
		IdleExpiresAt:            browser.IdleExpiresAt,
		AbsoluteExpiresAt:        browser.AbsoluteExpiresAt,
		EnabledIdentityProviders: enabledProviders,
		UserId:                   openapi_types.UUID(browser.User.ID),
		Email:                    openapi_types.Email(browser.User.Email),
		DisplayName:              browser.User.DisplayName,
		PasswordChangeRequired:   browser.User.MustChangePassword,
		PasswordPolicy:           passwordPolicy,
		CsrfToken:                browser.CSRFToken,
	}), nil
}

func (h apiHandler) RecordSessionActivity(ctx context.Context, _ api.RecordSessionActivityRequestObject) (api.RecordSessionActivityResponseObject, error) {
	browser, ok := session.BrowserSessionFromContext(ctx)
	if !ok {
		return nil, session.ErrUnauthenticated
	}
	return api.RecordSessionActivity200JSONResponse{IdleExpiresAt: browser.IdleExpiresAt, AbsoluteExpiresAt: browser.AbsoluteExpiresAt}, nil
}

func passwordPolicyResponse(policy passwordPolicyConfig) api.PasswordPolicy {
	return api.PasswordPolicy{
		// #nosec G115 -- values come from validated password configuration.
		MinLength: int32(policy.minLength),
		// #nosec G115 -- values come from validated password configuration.
		MaxLength: int32(policy.maxLength),
	}
}

func (h apiHandler) ChangeMyPassword(ctx context.Context, request api.ChangeMyPasswordRequestObject) (api.ChangeMyPasswordResponseObject, error) {
	if request.Body == nil || request.Body.NewPassword == nil {
		return nil, problemError(400, "invalid_password", "The password is invalid")
	}
	if err := h.users.ChangePassword(ctx, []byte(*request.Body.NewPassword)); err != nil {
		if errors.Is(err, identity.ErrProviderManaged) {
			return nil, problemError(409, "provider_managed", "Manage your password through your identity provider")
		}
		if errors.Is(err, identity.ErrInvalidPassword) {
			return nil, problemError(400, "invalid_password", "The password is invalid")
		}
		if errors.Is(err, identity.ErrInvalidUser) || errors.Is(err, session.ErrUnauthenticated) || errors.Is(err, session.ErrSessionExpired) {
			return nil, session.ErrUnauthenticated
		}
		return nil, problemError(503, "password_change_failed", "Password change is temporarily unavailable")
	}
	return api.ChangeMyPassword204Response{}, nil
}
