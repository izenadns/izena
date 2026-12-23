// Package connector runs DNS connectors in wazero.
package connector

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/izenadns/izena-connector-interface/abi"
	"github.com/izenadns/izena-connector-interface/connector"
)

// Provider presents one embedded reactor through the shared connector interface.
type Provider struct {
	wasm     []byte
	revision [32]byte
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
	return &Provider{wasm: wasm, revision: sha256.Sum256(wasm), pool: newTransportPool(options, transportPoolCapacity, maxConcurrentRequests)}
}

func (p *Provider) Start(ctx context.Context) error {
	runtime, err := newReactor(ctx, p.wasm, p.pool.options)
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

func (p *Provider) CacheRevision() [32]byte { return p.revision }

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
	client := &wasmClient{reactor: p.runtime, transport: transport}
	if p.manifest.Inventory {
		return &inventoryClient{client}, nil
	}
	return client, nil
}

var _ connector.Provider = (*Provider)(nil)
