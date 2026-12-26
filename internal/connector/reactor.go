package connector

import (
	"context"
	"crypto/rand"
	"errors"
	"runtime"
	"time"

	"github.com/izenadns/izena-connector-interface/abi"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/providerlimit"
	"github.com/izenadns/izena/internal/requestcontext"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

const (
	maxInstances           = 8
	maxBackgroundInstances = maxInstances / 2
	memoryPages            = 4096 // 256 MiB, including decoded zone response data.
	maxHTTPCalls           = abi.MaxHTTPCalls
)

type reactor struct {
	engine          wazero.Runtime
	compiled        wazero.CompiledModule
	slots           chan struct{}
	mutationSlots   chan struct{}
	backgroundSlots chan struct{}
	timeout         time.Duration
}

type invocation struct {
	request       abi.Request
	transport     *httpConnection
	endpoint      *pooledTransport
	featureStart  time.Time
	input         []byte
	output        []byte
	response      []byte
	httpCalls     int
	wrote         bool
	waited        time.Duration
	deferred      *providerlimit.Deferred
	transportLoss error
}

type callKey struct{}

func newReactor(ctx context.Context, wasm []byte, options HTTPOptions) (*reactor, error) {
	switch runtime.GOARCH {
	case "amd64", "arm64":
	default:
		return nil, errors.New("embedded DNS connectors require a wazero compiler architecture")
	}
	config := wazero.NewRuntimeConfigCompiler().
		WithCoreFeatures(api.CoreFeaturesV2).
		WithMemoryLimitPages(memoryPages).
		WithCloseOnContextDone(true)
	engine := wazero.NewRuntimeWithConfig(ctx, config)
	started := false
	defer func() {
		if !started {
			_ = engine.Close(context.WithoutCancel(ctx))
		}
	}()
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, engine); err != nil {
		return nil, err
	}
	_, err := engine.NewHostModuleBuilder(abi.ImportModule).
		NewFunctionBuilder().WithFunc(readInput).Export("read_input").
		NewFunctionBuilder().WithFunc(writeOutput).Export("write_output").
		NewFunctionBuilder().WithFunc(exchangeHTTP).Export("http_request").
		NewFunctionBuilder().WithFunc(readHTTPResponse).Export("http_response").
		Instantiate(ctx)
	if err != nil {
		return nil, err
	}
	module, err := engine.CompileModule(ctx, wasm)
	if err != nil {
		return nil, err
	}
	started = true
	mutationSlots := max(1, options.MutationSlots)
	return &reactor{
		engine: engine, compiled: module, timeout: max(options.Timeout, options.ActionTimeout),
		slots:           make(chan struct{}, maxInstances-mutationSlots),
		mutationSlots:   make(chan struct{}, mutationSlots),
		backgroundSlots: make(chan struct{}, maxBackgroundInstances),
	}, nil
}

func (r *reactor) run(ctx context.Context, transport *httpConnection, request abi.Request) (*invocation, error) {
	call := &invocation{request: request, transport: transport}
	ctx = context.WithValue(ctx, callKey{}, call)
	if transport != nil {
		if err := transport.waitForCredit(ctx, false); err != nil {
			return nil, err
		}
	}
	var probeTimeout time.Duration
	if request.Operation == abi.Probe {
		probeTimeout = requestcontext.BackgroundProbeTimeout(ctx)
	}
	background := probeTimeout > 0 || requestcontext.IsBackgroundWork(ctx)
	if background {
		select {
		case r.backgroundSlots <- struct{}{}:
			defer func() { <-r.backgroundSlots }()
		case <-ctx.Done():
			return nil, interrupted(ctx)
		}
	} else {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.timeout)
		defer cancel()
	}
	// Operations holding the shared mutation lock must be able to enter while
	// grant validation, reads and health probes occupy the other slots.
	slots := r.slots
	if locking.MutationLockHeld(ctx) {
		slots = r.mutationSlots
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	case <-ctx.Done():
		return nil, interrupted(ctx)
	}
	if background {
		// Only the sweep deadline applies while background work awaits admission.
		callTimeout := r.timeout
		if probeTimeout > 0 {
			callTimeout = probeTimeout
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, callTimeout)
		defer cancel()
	}
	module, err := r.engine.InstantiateModule(ctx, r.compiled, wazero.NewModuleConfig().
		WithName("").WithRandSource(rand.Reader).WithStartFunctions("_initialize"))
	if err != nil {
		return call, interrupted(ctx)
	}
	defer func() { _ = module.Close(context.WithoutCancel(ctx)) }()
	version, run := module.ExportedFunction("abi_version"), module.ExportedFunction("run")
	if version == nil || run == nil {
		return call, connector.ErrMalformed
	}
	values, err := version.Call(ctx)
	if err != nil {
		return call, interrupted(ctx)
	}
	if len(values) != 1 || values[0] != abi.Version {
		return call, connector.ErrUnsupported
	}
	if transport != nil {
		call.request.Settings = transport.settings
	}
	// A hint can expire while waiting for credit or a Wasm slot.
	if request.Operation == abi.GetZone && transport != nil {
		revision := requestcontext.ZoneFeaturesRevision(ctx)
		if endpoint, ok := transport.client.Transport.(*pooledTransport); ok && revision != "" {
			call.endpoint = endpoint
			call.featureStart = time.Now()
			call.request.Input = endpoint.features(revision, call.featureStart)
		}
	}
	raw, err := abi.Marshal(call.request)
	if err != nil || len(raw) > abi.MaxMessageBytes {
		return call, connector.ErrValidation
	}
	call.input = raw
	values, err = run.Call(ctx, uint64(len(raw)))
	if err != nil {
		return call, interrupted(ctx)
	}
	if len(values) != 1 || values[0] != 1 || len(call.output) == 0 {
		return call, &connector.Error{Kind: connector.ErrMalformed, Code: "invalid_connector_response"}
	}
	return call, nil
}

func interrupted(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return &connector.Error{Kind: connector.ErrTimeout, Code: "connector_interrupted", Cause: ctx.Err()}
	}
	return &connector.Error{Kind: connector.ErrUnavailable, Code: "connector_interrupted", Cause: ctx.Err()}
}

func readInput(ctx context.Context, module api.Module, offset, size uint32) uint32 {
	call, _ := ctx.Value(callKey{}).(*invocation)
	if call == nil || int(size) != len(call.input) || !module.Memory().Write(offset, call.input) {
		return 0
	}
	return 1
}

func writeOutput(ctx context.Context, module api.Module, offset, size uint32) uint32 {
	call, _ := ctx.Value(callKey{}).(*invocation)
	if call == nil || call.output != nil || size == 0 || size > abi.MaxMessageBytes {
		return 0
	}
	data, ok := module.Memory().Read(offset, size)
	if !ok {
		return 0
	}
	call.output = append([]byte(nil), data...)
	return 1
}

func readHTTPResponse(ctx context.Context, module api.Module, offset, size uint32) uint32 {
	call, _ := ctx.Value(callKey{}).(*invocation)
	if call == nil || len(call.response) == 0 || int(size) != len(call.response) || !module.Memory().Write(offset, call.response) {
		return 0
	}
	call.response = nil
	return 1
}
