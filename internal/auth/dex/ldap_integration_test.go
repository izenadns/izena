//go:build integration

package dex

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	directory "github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/secrets"
)

// This fixture speaks actual BER bind/search/StartTLS over a verified socket;
// it is intentionally not an emulation of a complete directory server.
type ldapFixture struct {
	host, ca, bindPassword, userPassword, subject string
	pauseBinds                                    atomic.Bool
	bindRequests                                  chan chan struct{}
	stopped                                       chan struct{}
	stopOnce                                      sync.Once
}

func (f *ldapFixture) stopBindings() { f.stopOnce.Do(func() { close(f.stopped) }) }

func newLDAPFixture(t *testing.T, startTLS bool) *ldapFixture {
	t.Helper()
	certificateServer := httptest.NewTLSServer(nil)
	certificate := certificateServer.TLS.Certificates[0]
	ca := providerCA(t, certificateServer)
	certificateServer.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &ldapFixture{host: listener.Addr().String(), ca: ca, bindPassword: uuid.NewString(), userPassword: uuid.NewString(), subject: uuid.NewString(), bindRequests: make(chan chan struct{}), stopped: make(chan struct{})}
	var connections sync.Map
	var work sync.WaitGroup
	work.Add(1)
	go func() {
		defer work.Done()
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Store(raw, true)
			work.Add(1)
			go func() {
				defer work.Done()
				defer connections.Delete(raw)
				defer func() { _ = raw.Close() }()
				var wire net.Conn = raw
				if !startTLS {
					secure := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
					if secure.Handshake() != nil {
						return
					}
					wire = secure
				}
				for {
					request, err := ber.ReadPacket(wire)
					if err != nil || len(request.Children) < 2 {
						return
					}
					id, operation := request.Children[0], request.Children[1]
					result := func(tag ber.Tag, code int64) bool {
						body := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
						body.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""))
						body.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
						body.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
						return writeLDAPResponse(wire, id, body) == nil
					}
					switch operation.Tag {
					case 23: // StartTLS extended request
						if !result(24, 0) {
							return
						}
						secure := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
						if secure.Handshake() != nil {
							return
						}
						wire = secure
					case 0: // simple bind
						if len(operation.Children) != 3 {
							return
						}
						if f.pauseBinds.Load() {
							release := make(chan struct{})
							select {
							case f.bindRequests <- release:
							case <-f.stopped:
								return
							}
							select {
							case <-release:
							case <-f.stopped:
								return
							}
						}
						dn, password := operation.Children[1].Data.String(), operation.Children[2].Data.String()
						code := int64(49)
						if dn == "cn=izena,dc=example,dc=test" && password == f.bindPassword || dn == "uid=alice,dc=example,dc=test" && password == f.userPassword {
							code = 0
						}
						if !result(1, code) {
							return
						}
					case 3: // search
						// The directory must apply its search filter; returning
						// Alice for every filter would falsely accept usernames.
						if len(operation.Children) < 7 || !matchesLDAPFixtureFilter(operation.Children[6]) {
							if !result(5, 0) {
								return
							}
							continue
						}
						entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 4, nil, "")
						entry.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "uid=alice,dc=example,dc=test", ""))
						attributes := ber.NewSequence("")
						for name, value := range map[string]string{"uid": "alice", "entryUUID": f.subject, "mail": "alice@example.test", "cn": "Alice"} {
							attribute := ber.NewSequence("")
							attribute.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, ""))
							values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
							values.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, value, ""))
							attribute.AppendChild(values)
							attributes.AppendChild(attribute)
						}
						entry.AppendChild(attributes)
						if writeLDAPResponse(wire, id, entry) != nil || !result(5, 0) {
							return
						}
					default:
						return
					}
				}
			}()
		}
	}()
	t.Cleanup(func() {
		f.stopBindings()
		_ = listener.Close()
		connections.Range(func(key, _ any) bool { _ = key.(net.Conn).Close(); return true })
		work.Wait()
	})
	return f
}

func TestStalledLDAPBindsDoNotBlockIdentityMutationsOrLocalSignIn(t *testing.T) {
	databaseURL := os.Getenv("IZENA_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Fatal("IZENA_TEST_DATABASE_URL is required")
	}
	pool, err := db.NewPool(databaseURL, config.DatabaseConfig{MaxConns: 4, MinConns: 1, StartupTimeout: 20 * time.Second, QueryTimeout: time.Second, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	fixture := newLDAPFixture(t, false)
	fixture.pauseBinds.Store(true)
	provider := testLDAPProvider("directory", "Directory")
	provider.LDAP.Host, provider.LDAP.RootCAFile = fixture.host, fixture.ca
	provider.LDAP.BindPassword = secrets.NewSecret([]byte(fixture.bindPassword))
	issuer := newMemoryIssuer(t)
	issuer.locker = pool
	issuer.providers = config.IdentityProvidersConfig{Providers: []config.IdentityProvider{provider}}
	if err := issuer.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = issuer.Close(context.Background()) })
	passwords, err := NewPasswordAdapter(issuer.storage, 12, 72)
	if err != nil {
		t.Fatal(err)
	}
	local := directory.LocalIdentity{UserID: uuid.NewString(), Email: "local@example.test"}
	localPassword := []byte(uuid.NewString())
	if err := passwords.Create(t.Context(), local, localPassword); err != nil {
		t.Fatal(err)
	}
	handler, err := issuer.Handler()
	if err != nil {
		t.Fatal(err)
	}
	request := newPasswordLoginRequest(t, handler, provider.ID, "alice@example.test", fixture.userPassword)
	recorder := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { handler.ServeHTTP(recorder, request); close(done) }()
	t.Cleanup(func() {
		fixture.stopBindings()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("LDAP sign-in did not stop after the fixture closed its binds")
		}
	})
	// Pause every bind, including Dex's final verification after provider
	// selection. Each network wait must leave the shared lock available.
	observedBind := false
verification:
	for {
		var release chan struct{}
		select {
		case release = <-fixture.bindRequests:
			observedBind = true
		case <-done:
			break verification
		case <-time.After(2 * time.Second):
			t.Fatal("LDAP sign-in did not reach its next bind")
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		err := pool.WithAdvisoryLock(ctx, locking.MembershipMutationLockKey, func(context.Context) error { return nil })
		cancel()
		if err != nil {
			t.Fatal("stalled LDAP bind blocked identity mutations", err)
		}
		localResponse := httptest.NewRecorder()
		localRequest := newPasswordLoginRequest(t, handler, "local", local.Email, string(localPassword))
		localContext, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		handler.ServeHTTP(localResponse, localRequest.WithContext(localContext))
		cancel()
		if localResponse.Code != http.StatusSeeOther || nativeSessionCookie(localResponse) == "" {
			t.Fatal("stalled LDAP bind blocked local sign-in")
		}
		close(release)
	}
	if !observedBind {
		t.Fatal("LDAP sign-in did not reach password verification")
	}
	if recorder.Code != http.StatusSeeOther || nativeSessionCookie(recorder) == "" {
		t.Fatal("LDAP sign-in failed after its binds resumed")
	}
}

func nativeSessionCookie(recorder *httptest.ResponseRecorder) string {
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == session.DexCookieName {
			return cookie.Value
		}
	}
	return ""
}

func writeLDAPResponse(wire io.Writer, id, body *ber.Packet) error {
	response := ber.NewSequence("")
	response.AppendChild(id)
	response.AppendChild(body)
	_, err := wire.Write(response.Bytes())
	return err
}

func matchesLDAPFixtureFilter(filter *ber.Packet) bool {
	switch filter.Tag {
	case 0: // and
		for _, child := range filter.Children {
			if !matchesLDAPFixtureFilter(child) {
				return false
			}
		}
		return true
	case 1: // or
		for _, child := range filter.Children {
			if matchesLDAPFixtureFilter(child) {
				return true
			}
		}
		return false
	case 3: // equality
		if len(filter.Children) != 2 {
			return false
		}
		attributes := map[string]string{"mail": "alice@example.test", "uid": "alice", "objectClass": "person", "cn": "Alice"}
		return attributes[filter.Children[0].Data.String()] == filter.Children[1].Data.String()
	case 7: // presence
		return filter.Data.String() == "objectClass"
	default:
		return false
	}
}
