package access

import (
	"context"
	"errors"

	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

func (s *Service) ListGlobalAdministrators(ctx context.Context, actor authz.Principal) ([]db.GrantIdentityRecord, error) {
	if err := s.authorizer.RequireGlobalAdministrator(ctx, actor); err != nil {
		return nil, err
	}
	principals, err := s.relationships.ListGlobalAdministrators(ctx)
	if err != nil {
		return nil, err
	}
	identities, err := s.grantIdentities(ctx, principals)
	if err != nil {
		return nil, errors.Join(ErrDirectory, err)
	}
	return identities, nil
}

func (s *Service) SetGlobalAdministrator(ctx context.Context, actor, principal authz.Principal, granted bool) error {
	if !granted && actor.Identity() == principal {
		return authz.ErrForbidden
	}
	return s.locker.Lock(ctx, func(lockContext context.Context) error {
		if err := s.authorizer.RequireGlobalAdministrator(lockContext, actor); err != nil {
			return err
		}
		if !principal.ValidGrantTarget() {
			return ErrInvalid
		}
		if !granted {
			return s.relationships.DeleteGlobalAdministrator(lockContext, principal)
		}
		identity, err := s.principal(lockContext, principal)
		if err != nil {
			return err
		}
		if !identity.Active {
			return ErrDisabled
		}
		return s.relationships.EnsureGlobalAdministrator(lockContext, principal)
	})
}
