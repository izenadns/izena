// Package connector runs DNS connectors in wazero.
package connector

import (
	"context"
	"errors"
	"time"

	"github.com/izenadns/izena-connector-interface/abi"
	"github.com/izenadns/izena-connector-interface/connector"
)

// Bundled loads the reactors included in the executable.
func Bundled(options HTTPOptions) ([]*Provider, error) {
	artifacts, err := loadBundle()
	if err != nil {
		return nil, err
	}
	providers := make([]*Provider, 0, len(artifacts))
	for _, artifact := range artifacts {
		providers = append(providers, NewProvider(artifact.wasm, options))
	}
	return providers, nil
}

// OpenBundled loads one reactor by its embedded filename.
func OpenBundled(name string, options HTTPOptions) (*Provider, error) {
	artifacts, err := loadBundle()
	if err != nil {
		return nil, err
	}
	for _, artifact := range artifacts {
		if artifact.name == name {
			return NewProvider(artifact.wasm, options), nil
		}
	}
	return nil, errors.New("connector is missing from the bundle")
}

// Provider presents one embedded reactor through the shared connector interface.
type Provider struct {
	wasm     []byte
	pool     *transportPool
	manifest abi.Manifest
	runtime  *reactor
}

func NewProvider(wasm []byte, options HTTPOptions) *Provider {
	if options.Timeout <= 0 {
		options.Timeout = 10 * time.Second
	}
	if options.ActionTimeout <= 0 {
		options.ActionTimeout = 30 * time.Second
	}
	return &Provider{wasm: wasm, pool: newTransportPool(options, transportPoolCapacity, maxConcurrentRequests)}
}

func (p *Provider) Start(ctx context.Context) error {
	runtime, err := newReactor(ctx, p.wasm, max(p.pool.options.Timeout, p.pool.options.ActionTimeout))
	if err != nil {
		return err
	}
	manifest, err := invoke[abi.Manifest](ctx, runtime, nil, abi.Request{Operation: abi.Describe})
	if err == nil {
		err = validateManifest(manifest)
	}
	if err != nil {
		_ = runtime.engine.Close(context.WithoutCancel(ctx))
		return err
	}
	p.manifest, p.runtime = manifest, runtime
	return nil
}

func (p *Provider) Close(ctx context.Context) error {
	err := p.pool.Close(ctx)
	if p.runtime != nil {
		return errors.Join(err, p.runtime.engine.Close(context.WithoutCancel(ctx)))
	}
	return err
}

func (p *Provider) Describe() connector.Description { return p.manifest.Description }

func (p *Provider) PrepareSettings(ctx context.Context, settings map[string]string) (connector.PreparedSettings, error) {
	if p.runtime == nil {
		return connector.PreparedSettings{}, connector.ErrUnavailable
	}
	prepared, err := invoke[connector.PreparedSettings](ctx, p.runtime, nil, abi.Request{Operation: abi.PrepareSettings, Settings: publicSettings(p.manifest.Description, settings)})
	if err != nil {
		return connector.PreparedSettings{}, err
	}
	_, err = p.pool.bind(p.manifest, connector.ConnectionConfig{Settings: prepared.Settings})
	if err != nil {
		return connector.PreparedSettings{}, err
	}
	return prepared, nil
}

func (p *Provider) Connect(config connector.ConnectionConfig) (connector.Client, error) {
	if p.runtime == nil {
		return nil, connector.ErrUnavailable
	}
	transport, err := p.pool.bind(p.manifest, config)
	if err != nil {
		return nil, err
	}
	return &wasmClient{reactor: p.runtime, transport: transport}, nil
}

var _ connector.Provider = (*Provider)(nil)
