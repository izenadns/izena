package connector

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/izenadns/izena-connector-interface/abi"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/connectortest"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/providerlimit"
	"github.com/izenadns/izena/internal/requestcontext"
)

func TestSharedActionStopsAfterOptionalTransportLoss(t *testing.T) {
	provider := startedFixture(t)
	provider.pool.options.Admission = &testBudget{}
	for _, status := range []int{0, http.StatusForbidden, http.StatusTooManyRequests} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var sends atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost:
					sends.Add(1)
				case status == 0:
					panic(http.ErrAbortHandler)
				default:
					w.WriteHeader(status)
				}
				_, _ = fmt.Fprint(w, `{}`)
			}))
			defer upstream.Close()
			client, err := provider.Connect(connector.ConnectionConfig{Settings: map[string]string{"endpoint": upstream.URL}})
			if err != nil {
				t.Fatal(err)
			}
			ctx := requestcontext.WithSharedRoute(t.Context())
			err = client.NotifyZone(ctx, "zone")
			if requestcontext.SharedRouteLost(ctx) != (status == 0) {
				t.Fatal("transport evidence was lost or confused with provider response")
			}
			var deferred *providerlimit.Deferred
			var attempt interface{ MutationAttempted() bool }
			switch status {
			case 0:
				if !errors.Is(err, connector.ErrUnavailable) || !errors.As(err, &attempt) || attempt.MutationAttempted() || sends.Load() != 0 {
					t.Fatalf("lost connection: %v, sends=%d", err, sends.Load())
				}
			case http.StatusForbidden:
				if err != nil || sends.Load() != 1 {
					t.Fatalf("optional lookup refused: %v, sends=%d", err, sends.Load())
				}
			case http.StatusTooManyRequests:
				if !errors.As(err, &deferred) || sends.Load() != 0 {
					t.Fatalf("deferred lookup: %v, sends=%d", err, sends.Load())
				}
			}
		})
	}
}

func TestReactorUsesBoundHostTransport(t *testing.T) {
	key := randomFixtureKey()
	var requests atomic.Int32
	var deletes, transfers atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+key {
			t.Error("host did not supply the expected authentication")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /dns/probe":
			_, _ = fmt.Fprint(w, `{"Value":{"Version":"1.0"}}`)
		case "GET /dns/capabilities":
			_, _ = fmt.Fprint(w, `{"Value":{"Provider":"fixture","RecordModel":"records"}}`)
		case "GET /dns/get_zone":
			_, _ = fmt.Fprint(w, `{"Value":{"ID":"zone","Name":"example.test.","Capabilities":{"WriteRecords":true}}}`)
		case "GET /dns/get_zone_settings":
			_, _ = fmt.Fprint(w, `{"Value":{"Values":{"mode":{"String":"default"}}}}`)
		case "PATCH /dns/patch_zone_settings":
			var body connector.ZoneSettingsPatch
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Set["mode"].String == nil || *body.Set["mode"].String != "custom" {
				t.Error("zone settings patch sent an unexpected input")
			}
			_, _ = fmt.Fprint(w, `{}`)
		case "POST /dns/create_record/zone":
			var body connector.IndividualRecordInput
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Options["pinned"].Boolean == nil || *body.Options["pinned"].Boolean {
				t.Error("record creation lost the explicit false option")
			}
			_, _ = fmt.Fprint(w, `{"Value":{"ID":"record","Options":{"pinned":{"Boolean":false}}}}`)
		case "GET /dns/list_records_page/zone":
			_, _ = fmt.Fprint(w, `{"Value":{"Items":[{"ID":"record"}]}}`)
		case "GET /dns/get_record/zone/record":
			_, _ = fmt.Fprint(w, `{"Value":{"ID":"record"}}`)
		case "PATCH /dns/update_record/zone/record":
			var body connector.IndividualRecordInput
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Content != "192.0.2.3" {
				t.Error("record update lost its content")
			}
			_, _ = fmt.Fprint(w, `{"Value":{"ID":"record","Content":"192.0.2.3"}}`)
		case "DELETE /dns/delete_record/zone/record":
			deletes.Add(1)
			_, _ = fmt.Fprint(w, `{}`)
		case "POST /dns/axfr_zone/zone":
			transfers.Add(1)
			_, _ = fmt.Fprint(w, `{}`)
		default:
			t.Errorf("unexpected host request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(upstream.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw})
	provider := startedFixture(t)
	settings := map[string]string{"endpoint": upstream.URL + "/dns", "ca": string(ca)}
	prepared, err := provider.PrepareSettings(t.Context(), settings)
	if err != nil || prepared.TargetKey != settings["endpoint"] {
		t.Fatalf("PrepareSettings() = %+v, %v", prepared, err)
	}
	if _, err := provider.PrepareSettings(t.Context(), map[string]string{
		"endpoint": upstream.URL, "ca": "invalid certificate",
	}); !errors.Is(err, connector.ErrInvalidServerTLS) {
		t.Fatal("host accepted an invalid private CA bundle")
	}

	client, err := provider.Connect(connector.ConnectionConfig{
		Settings: prepared.Settings,
		Secrets:  map[string]string{"token": key},
	})
	if err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 0 || provider.Describe().ID != "fixture" {
		t.Fatal("description or connection construction contacted the upstream")
	}
	profile, err := client.Probe(t.Context())
	if err != nil || profile.Version != "1.0" {
		t.Fatalf("Probe() = %+v, %v", profile, err)
	}
	capabilities, err := client.Capabilities(t.Context())
	if err != nil || capabilities.Provider != provider.Describe().ID || capabilities.RecordModel != connector.RecordModelIndividual {
		t.Fatalf("Capabilities() = %+v, %v", capabilities, err)
	}
	const zoneID = "zone"
	zone, err := client.GetZone(t.Context(), zoneID)
	if err != nil || zone.ID != zoneID || zone.Capabilities == nil || !zone.Capabilities.WriteRecords {
		t.Fatalf("GetZone() = %+v, %v", zone, err)
	}
	zoneSettings := client.(connector.ZoneSettingsOperations)
	values, err := zoneSettings.GetZoneSettings(t.Context(), zoneID)
	if err != nil || values.Values["mode"].String == nil || *values.Values["mode"].String != "default" {
		t.Fatalf("GetZoneSettings() = %+v, %v", values, err)
	}
	mode := "custom"
	if err := zoneSettings.PatchZoneSettings(t.Context(), zoneID, connector.ZoneSettingsPatch{
		Set: map[string]connector.SettingValue{"mode": {String: &mode}},
	}); err != nil {
		t.Fatal(err)
	}
	pinned := false
	recordClient := client.(connector.IndividualRecordOperations)
	record, err := recordClient.CreateRecord(t.Context(), zoneID, connector.IndividualRecordInput{
		Options: map[string]connector.SettingValue{"pinned": {Boolean: &pinned}},
	})
	if value := record.Options["pinned"].Boolean; err != nil || record.ID != "record" || value == nil || *value {
		t.Fatalf("CreateRecord() = %+v, %v", record, err)
	}
	records, err := recordClient.ListRecords(t.Context(), zoneID)
	if err != nil || len(records) != 1 || records[0].ID != record.ID {
		t.Fatalf("ListRecords() = %+v, %v", records, err)
	}
	if got, err := recordClient.GetRecord(t.Context(), zoneID, record.ID); err != nil || got.ID != record.ID {
		t.Fatalf("GetRecord() = %+v, %v", got, err)
	}
	updated, err := recordClient.UpdateRecord(t.Context(), zoneID, record.ID, connector.IndividualRecordInput{Content: "192.0.2.3"})
	if err != nil || updated.ID != record.ID || updated.Content != "192.0.2.3" {
		t.Fatalf("UpdateRecord() = %+v, %v", updated, err)
	}
	if err := recordClient.DeleteRecord(t.Context(), zoneID, record.ID); err != nil {
		t.Fatal(err)
	}
	if err := client.AxfrZone(t.Context(), zoneID); err != nil {
		t.Fatal(err)
	}
	if deletes.Load() != 1 || transfers.Load() != 1 {
		t.Fatalf("got %d record deletions and %d transfers, want one each", deletes.Load(), transfers.Load())
	}
	if requests.Load() != 11 {
		t.Fatalf("host sent %d HTTP requests, want 11", requests.Load())
	}
}

func TestReactorReservesCapacityDuringHealthChecks(t *testing.T) {
	for _, writers := range []int{1, 2} {
		t.Run(fmt.Sprintf("writers=%d", writers), func(t *testing.T) {
			checkReactorCapacity(t, writers)
		})
	}
}

func checkReactorCapacity(t *testing.T, writers int) {
	t.Helper()
	entered := make(chan string, maxInstances)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- r.URL.Query().Get("id")
		<-r.Context().Done()
	}))
	t.Cleanup(slow.Close)
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/get_zone":
			_, _ = fmt.Fprint(w, `{"Value":{"ID":"example.test.","Name":"example.test."}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(healthy.Close)

	provider := startedFixtureWithWriters(t, writers)
	connect := func(baseURL string) connector.Client {
		t.Helper()
		client, err := provider.Connect(connector.ConnectionConfig{Settings: map[string]string{"endpoint": baseURL}})
		if err != nil {
			t.Fatal(err)
		}
		return client
	}
	background := connect(slow.URL)
	foreground := connect(healthy.URL)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	var probes sync.WaitGroup
	t.Cleanup(func() {
		cancel()
		probes.Wait()
	})
	for range maxInstances / 2 {
		probes.Go(func() { _, _ = background.Probe(requestcontext.WithBackgroundProbe(ctx, 5*time.Second)) })
		probes.Go(func() { _, _ = background.GetZone(requestcontext.WithBackgroundWork(ctx), "example.test.") })
	}
	for range maxBackgroundInstances {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal("background work did not reach the upstream")
		}
	}

	// Fill the remaining general slots. A single-writer deployment
	// can admit one more foreground request than a two-writer deployment.
	block := func(callCtx context.Context, id string) {
		t.Helper()
		probes.Go(func() { _, _ = background.GetZone(callCtx, id) })
		select {
		case got := <-entered:
			if got != id {
				t.Fatalf("admitted %q instead of %q", got, id)
			}
		case <-ctx.Done():
			t.Fatal("reserved capacity unavailable")
		}
	}
	for range maxInstances - maxBackgroundInstances - writers {
		block(ctx, "read.test.")
	}
	for i := 1; i < writers; i++ {
		block(locking.WithMutationLock(ctx), "write.test.")
	}
	write, end := context.WithTimeout(ctx, time.Second)
	defer end()
	if _, err := foreground.GetZone(locking.WithMutationLock(write), "example.test."); err != nil {
		t.Fatalf("mutation preflight with reads saturated: %v", err)
	}
	select {
	case <-entered:
		t.Fatal("background probes or census reads used capacity reserved for foreground operations")
	default:
	}
}

func TestZoneFeaturesExpireDuringAdmission(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("features") {
			t.Error("expired features reached the connector")
		}
		_, _ = fmt.Fprint(w, `{"Value":{"ID":"zone","BackendFeatures":{"enabled":true}}}`)
	}))
	defer upstream.Close()
	provider := startedFixture(t)
	budget := &testBudget{}
	provider.pool.options.Admission = budget
	client, err := provider.Connect(connector.ConnectionConfig{ConnectionID: "a", Settings: map[string]string{"endpoint": upstream.URL}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := requestcontext.WithZoneFeatures(t.Context(), "v1")
	if _, err := client.GetZone(ctx, "zone"); err != nil {
		t.Fatal(err)
	}
	// Leave less time on the hint than the next admission wait.
	budget.refill = 100 * time.Millisecond
	provider.pool.mu.Lock()
	provider.pool.entries["a"].observed = time.Now().Add(-featureLifetime + budget.refill/2)
	provider.pool.mu.Unlock()
	if _, err := client.GetZone(ctx, "zone"); err != nil {
		t.Fatal(err)
	}
}

func TestReactorReservesCapacityForTheMutationLockHolder(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/get_zone_metadata/example.test." {
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprint(w, `{"Value":{"ID":"example.test."}}`)
	}))
	t.Cleanup(upstream.Close)
	provider := startedFixture(t)
	client, err := provider.Connect(connector.ConnectionConfig{Settings: map[string]string{"endpoint": upstream.URL}})
	if err != nil {
		t.Fatal(err)
	}
	for range cap(provider.runtime.slots) {
		provider.runtime.slots <- struct{}{}
	}
	// A local wait that never entered Wasm is not a provider timeout.
	original := provider.runtime.timeout
	provider.runtime.timeout = time.Millisecond
	shared := requestcontext.WithSharedRoute(t.Context())
	_, err = client.GetZoneMetadata(shared, "example.test.")
	provider.runtime.timeout = original
	var local *connector.Error
	if !errors.As(err, &local) || !errors.Is(err, connector.ErrTimeout) || local.Code != "connector_interrupted" || requestcontext.SharedRouteLost(shared) || shared.Err() != nil {
		t.Fatalf("slot wait classified as transport failure: %v", err)
	}
	// The lock holder also needs read operations, for example during deletion.
	ctx, cancel := context.WithTimeout(locking.WithMutationLock(t.Context()), 2*time.Second)
	defer cancel()
	zone, err := client.GetZoneMetadata(ctx, "example.test.")
	if err != nil || zone.ID != "example.test." {
		t.Fatalf("GetZoneMetadata() under the mutation lock = %q, %v", zone.ID, err)
	}
}

func TestBackgroundProbeGetsFullTimeoutAfterAdmission(t *testing.T) {
	provider := startedFixture(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"Value":{"Version":"1.0"}}`)
	}))
	t.Cleanup(upstream.Close)
	client, err := provider.Connect(connector.ConnectionConfig{Settings: map[string]string{"endpoint": upstream.URL}})
	if err != nil {
		t.Fatal(err)
	}
	prober, ok := client.(*wasmClient)
	if !ok {
		t.Fatal("embedded connector did not supply a Wasm client")
	}

	// Hold every shared slot to exercise waiting after background admission.
	for range cap(provider.runtime.slots) {
		provider.runtime.slots <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	t.Cleanup(cancel)
	const probeTimeout = 3 * time.Second
	done := make(chan error, 1)
	go func() {
		_, err := prober.ProbeBackground(ctx, probeTimeout)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("probe completed before admission: %v", err)
	case <-time.After(probeTimeout + time.Millisecond):
	}
	<-provider.runtime.slots
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("probe failed after admission: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("probe did not complete after admission")
	}
}

func TestReactorRejectsRedirectAndDoesNotDiscloseCredentials(t *testing.T) {
	key := randomFixtureKey() + `"-quoted`
	var redirected atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		redirected.Add(1)
	}))
	defer target.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", target.URL)
		w.WriteHeader(http.StatusFound)
		_, _ = fmt.Fprintf(w, `{"error":%q}`, key)
	}))
	defer upstream.Close()
	client, err := startedFixture(t).Connect(connector.ConnectionConfig{
		Settings: map[string]string{"endpoint": upstream.URL},
		Secrets:  map[string]string{"token": key},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Probe(t.Context())
	if !errors.Is(err, connector.ErrRedirect) || connector.ErrorDetail(err) != "" || redirected.Load() != 0 {
		t.Fatal("redirect was followed or its diagnostic exposed the credential")
	}
}

func startedFixture(t *testing.T) *Provider {
	t.Helper()
	return startedFixtureWithWriters(t, 1)
}

func startedFixtureWithWriters(t *testing.T, writers int) *Provider {
	t.Helper()
	provider := NewProvider(connectortest.Wasm(t), HTTPOptions{Timeout: 30 * time.Second, MutationSlots: writers})
	if err := provider.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := provider.Close(context.WithoutCancel(t.Context())); err != nil {
			t.Error(err)
		}
	})
	return provider
}

func randomFixtureKey() string {
	var key [16]byte
	rand.Read(key[:])
	return hex.EncodeToString(key[:])
}

func TestReactorCancellationStopsHostHTTP(t *testing.T) {
	provider := startedFixture(t)
	entered := make(chan struct{})
	stopped := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(entered)
		<-r.Context().Done()
		close(stopped)
	}))
	defer upstream.Close()
	client, err := provider.Connect(connector.ConnectionConfig{Settings: map[string]string{"endpoint": upstream.URL}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := client.Probe(ctx)
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("host HTTP request did not reach the fixture")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Probe() = %v, want cancellation", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation did not return from the guest")
	}
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation did not stop the host HTTP request")
	}
}

func TestRecordContinuationAndSizeFallback(t *testing.T) {
	var detailPages atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch r.URL.Path {
		case "/list_records_page/detail":
			switch detailPages.Add(1) {
			case 1:
				if q.Get("limit") == "1000" && q.Get("cursor") == "" {
					_, _ = fmt.Fprint(w, `{"Value":{"Items":[{"ID":"discard"}],"NextCursor":"next+/"}}`)
					return
				}
			case 2:
				if q.Get("limit") == "1000" && q.Get("cursor") == "next+/" {
					_, _ = fmt.Fprint(w, `{"Error":{"Kind":"too_large"}}`)
					return
				}
			case 3:
				if q.Get("limit") == "100" && q.Get("cursor") == "" {
					_, _ = fmt.Fprint(w, `{"Value":{"Items":[{"ID":"restarted"}]}}`)
					return
				}
			}
		case "/list_records_page/throttled":
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		case "/get_zone_inventory":
			switch q.Get("id") {
			case "first":
				_, _ = fmt.Fprint(w, `{"Value":{"Zone":{"ID":"first","DNSSEC":true},"RecordLimit":500},"Error":{"Kind":"too_large"}}`)
			case "broken":
				_, _ = fmt.Fprint(w, `{"Value":{"Zone":{"ID":"broken","DNSSEC":true},"RecordLimit":500},"Error":{"Kind":"malformed"}}`)
			default:
				_ = json.NewEncoder(w).Encode(map[string]abi.ZoneInventory{"Value": {
					Zone:        connector.Zone{ID: q.Get("id"), DNSSEC: new(true)},
					RecordLimit: 500,
					Records: connector.Page[connector.IndividualRecord]{
						Items: []connector.IndividualRecord{{ID: "original"}}, NextCursor: "next+/",
					},
				}})
			}
			return
		case "/list_records_page/later", "/list_records_page/paged", "/list_records_page/missing":
			if q.Get("cursor") == "next+/" && q.Get("limit") == "500" {
				switch r.URL.Path {
				case "/list_records_page/later":
					_, _ = fmt.Fprint(w, `{"Error":{"Kind":"too_large"}}`)
				case "/list_records_page/missing":
					_, _ = fmt.Fprint(w, `{"Value":{}}`)
				default:
					_, _ = fmt.Fprint(w, `{"Value":{"Items":[{"ID":"last"}]}}`)
				}
				return
			}
			fallthrough
		case "/list_records_page/first":
			if q.Get("cursor") == "" && q.Get("limit") == "100" {
				_, _ = fmt.Fprint(w, `{"Value":{"Items":[{"ID":"restarted"}]}}`)
				return
			}
		}
		t.Errorf("unexpected inventory read %s", r.URL)
		http.NotFound(w, r)
	}))
	t.Cleanup(upstream.Close)
	provider := startedFixture(t)
	provider.manifest.Inventory = true
	provider.pool.options.Admission = &testBudget{}
	client, err := provider.Connect(connector.ConnectionConfig{Settings: map[string]string{"endpoint": upstream.URL}})
	if err != nil {
		t.Fatal(err)
	}
	reader := client.(connector.InventoryReader)
	detail, err := client.(connector.IndividualRecordOperations).ListRecords(t.Context(), "detail")
	if err != nil || len(detail) != 1 || detail[0].ID != "restarted" {
		t.Fatalf("detail restart = %+v, %v", detail, err)
	}
	for _, id := range []string{"paged", "first", "later", "broken", "missing", "throttled"} {
		zone, records, err := reader.GetZoneInventory(t.Context(), id)
		if zone.DNSSEC == nil || !*zone.DNSSEC {
			t.Fatalf("%s lost signing on record read: %v", id, err)
		}
		if id == "throttled" {
			var deferred *providerlimit.Deferred
			if !errors.As(err, &deferred) || deferred.RetryAfter != time.Minute || len(records) != 0 {
				t.Fatalf("deferred inventory = %v, %v", records, err)
			}
			continue
		}
		if id == "broken" || id == "missing" {
			if !errors.Is(err, connector.ErrMalformed) || len(records) != 0 {
				t.Fatalf("expected malformed: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if id == "paged" {
			if len(records) != 2 || records[0].ID != "original" || records[1].ID != "last" {
				t.Fatalf("combined pages: %+v", records)
			}
		} else if len(records) != 1 || records[0].ID != "restarted" {
			t.Fatalf("%s retained partial results: %+v", id, records)
		}
	}
}
