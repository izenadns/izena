package access

import (
	"context"
	"errors"

	"github.com/izenadns/izena/internal/authz"
)

func (s *Service) ListGlobalAdministrators(ctx context.Context, actor authz.Principal) ([]Identity, error) {
	if err := s.authorizer.RequireGlobalAdministrator(ctx, actor); err != nil {
		return nil, err
	}
	principals, err := s.relationships.ListGlobalAdministrators(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]Identity, 0, len(principals))
	for _, principal := range principals {
		identity, err := s.principal(ctx, principal)
		if err != nil {
			if errors.Is(err, ErrInvalid) {
				return nil, authz.ErrAuthorizationStore
			}
			return nil, errors.Join(ErrDirectory, err)
		}
		result = append(result, Identity{Principal: principal, Name: identity.Name, Email: identity.Email})
	}
	return result, nil
}

func (s *Service) GrantGlobalAdministrator(ctx context.Context, actor, principal authz.Principal) error {
	return s.locker.Lock(ctx, func(lockContext context.Context) error {
		if err := s.authorizer.RequireGlobalAdministrator(lockContext, actor); err != nil {
			return err
		}
		identity, err := s.principal(lockContext, principal)
		if err != nil {
			return err
		}
		if err := identity.requireEnabled(); err != nil {
			return err
		}
		return s.relationships.EnsureGlobalAdministrator(lockContext, principal)
	})
}

func (s *Service) RevokeGlobalAdministrator(ctx context.Context, actor, principal authz.Principal) error {
	if actor.Identity() == principal {
		return authz.ErrForbidden
	}
	return s.locker.Lock(ctx, func(lockContext context.Context) error {
		if err := s.authorizer.RequireGlobalAdministrator(lockContext, actor); err != nil {
			return err
		}
		return s.relationships.DeleteGlobalAdministrator(lockContext, principal)
	})
}
