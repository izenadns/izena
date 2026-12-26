package server

import (
	"slices"

	"github.com/izenadns/izena-connector-interface/connector"
)

type Registry struct {
	providers map[string]connector.Provider
	ids       []string
}

func NewRegistry(providers ...connector.Provider) (*Registry, error) {
	registry := &Registry{providers: make(map[string]connector.Provider, len(providers))}
	for _, provider := range providers {
		if provider == nil {
			return nil, ErrInvalidServer
		}
		id := provider.Describe().ID
		if id == "" || registry.providers[id] != nil {
			return nil, ErrInvalidServer
		}
		registry.providers[id] = provider
		registry.ids = append(registry.ids, id)
	}
	slices.Sort(registry.ids)
	return registry, nil
}

func (r *Registry) provider(id string) connector.Provider {
	return r.providers[id]
}

func (s *Service) ProviderName(id string) string {
	return s.providerDescription(id).Name
}

func (s *Service) ProviderDescriptions() []connector.Description {
	result := make([]connector.Description, 0, len(s.registry.ids))
	for _, id := range s.registry.ids {
		result = append(result, s.registry.provider(id).Describe())
	}
	return result
}
