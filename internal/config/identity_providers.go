package config

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// IdentityProvidersConfig configures the embedded Dex connectors.
type IdentityProvidersConfig struct {
	Providers           []IdentityProvider `json:"providers"`
	PasswordMethodOrder []string           `json:"-"`
}

func (c IdentityProvidersConfig) validateStructure(allowLoopback bool) error {
	if len(c.Providers) > 16 {
		return configError(EnvIdentityProvidersFile, ErrInvalid)
	}
	if !validPasswordMethodOrder(c.PasswordMethodOrder) {
		return configError(EnvAuthMethodOrder, ErrInvalid)
	}
	if c.PasswordMethodOrder != nil && len(c.PasswordMethodOrder) == 0 && !c.hasProviderType("oidc") {
		return configError(EnvAuthMethodOrder, ErrConflict)
	}
	if c.PasswordMethodOrder != nil && slices.Contains(c.PasswordMethodOrder, "ldap") && !c.hasProviderType("ldap") {
		return configError(EnvAuthMethodOrder, ErrConflict)
	}
	seen := make(map[string]bool)
	oidcCount := 0
	for _, p := range c.Providers {
		if !providerID.MatchString(p.ID) || reservedProviderID(p.ID) || seen[p.ID] || !providerText(p.Name, 200) {
			return configError(EnvIdentityProvidersFile, ErrInvalid)
		}
		seen[p.ID] = true
		if p.Type == "oidc" {
			oidcCount++
			if oidcCount > 1 {
				return configError(EnvIdentityProvidersFile, ErrConflict)
			}
		}
		valid := p.Type == "oidc" && p.OIDC != nil && p.LDAP == nil && validOIDCProvider(*p.OIDC, allowLoopback) || p.Type == "ldap" && p.LDAP != nil && p.OIDC == nil && validLDAPProvider(*p.LDAP)
		if !valid {
			return configError(EnvIdentityProvidersFile, ErrInvalid)
		}
	}
	return nil
}

// EffectivePasswordMethodOrder returns the configured order, defaulting to
// local then LDAP when the environment variable was not set. A non-nil empty
// slice deliberately disables password authentication entirely.
func (c IdentityProvidersConfig) EffectivePasswordMethodOrder() []string {
	if c.PasswordMethodOrder == nil {
		return []string{"local", "ldap"}
	}
	return append([]string(nil), c.PasswordMethodOrder...)
}

type IdentityProvider struct {
	ID   string        `json:"id"`
	Name string        `json:"name"`
	Type string        `json:"type"`
	OIDC *OIDCProvider `json:"oidc,omitempty"`
	LDAP *LDAPProvider `json:"ldap,omitempty"`
}

type OIDCProvider struct {
	Issuer           string   `json:"issuer"`
	ClientID         string   `json:"client_id"`
	ClientSecretFile string   `json:"client_secret_file"`
	RootCAFile       string   `json:"root_ca_file,omitempty"`
	Scopes           []string `json:"scopes,omitempty"`
	ClientSecret     Secret   `json:"-"`
}

type LDAPProvider struct {
	Host             string         `json:"host"`
	StartTLS         bool           `json:"start_tls,omitempty"`
	RootCAFile       string         `json:"root_ca_file,omitempty"`
	BindDN           string         `json:"bind_dn"`
	BindPasswordFile string         `json:"bind_password_file"`
	UserSearch       LDAPUserSearch `json:"user_search"`
	BindPassword     Secret         `json:"-"`
}

type LDAPUserSearch struct {
	BaseDN    string `json:"base_dn"`
	Filter    string `json:"filter,omitempty"`
	IDAttr    string `json:"id_attr"`
	EmailAttr string `json:"email_attr"`
	NameAttr  string `json:"name_attr"`
}

var providerID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)

func loadIdentityProviders(get lookupEnv, read readFile, devMode bool) (IdentityProvidersConfig, error) {
	providers := IdentityProvidersConfig{PasswordMethodOrder: loadPasswordMethodOrder(get)}
	path, err := optional(get, EnvIdentityProvidersFile, "")
	if err != nil {
		return providers, err
	}
	if path == "" {
		return providers, providers.validateStructure(devMode)
	}
	data, err := read(path)
	if err != nil {
		return IdentityProvidersConfig{}, configError(EnvIdentityProvidersFile, ErrUnreadable)
	}
	if len(data) > maxSecretFileBytes {
		return IdentityProvidersConfig{}, configError(EnvIdentityProvidersFile, ErrInvalid)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&providers); err != nil {
		return providers, configError(EnvIdentityProvidersFile, ErrInvalid)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return providers, configError(EnvIdentityProvidersFile, ErrInvalid)
	}
	if err := providers.validateStructure(devMode); err != nil {
		return providers, err
	}
	for index := range providers.Providers {
		provider := &providers.Providers[index]
		if provider.Type == "oidc" {
			provider.OIDC.ClientSecret, err = readCredential(provider.OIDC.ClientSecretFile, EnvIdentityProvidersFile, read, 1, maxSecretFileBytes)
		} else {
			provider.LDAP.BindPassword, err = readCredential(provider.LDAP.BindPasswordFile, EnvIdentityProvidersFile, read, 1, maxSecretFileBytes)
		}
		if err != nil {
			return providers, err
		}
	}
	return providers, nil
}

func loadPasswordMethodOrder(get lookupEnv) []string {
	value, configured := get(EnvAuthMethodOrder)
	if !configured {
		return nil
	}
	if strings.TrimSpace(value) == "" {
		return []string{}
	}
	methods := strings.Split(value, ",")
	for index := range methods {
		methods[index] = strings.TrimSpace(methods[index])
	}
	return methods
}

func validPasswordMethodOrder(methods []string) bool {
	seen := make(map[string]bool, len(methods))
	for _, method := range methods {
		if method != "local" && method != "ldap" || seen[method] {
			return false
		}
		seen[method] = true
	}
	return true
}

func (c IdentityProvidersConfig) hasProviderType(kind string) bool {
	return slices.ContainsFunc(c.Providers, func(provider IdentityProvider) bool { return provider.Type == kind })
}

func reservedProviderID(id string) bool {
	switch id {
	case "local", "login", "callback", "logout":
		return true
	default:
		return false
	}
}

func providerText(value string, max int) bool {
	return value != "" && len(value) <= max && utf8.ValidString(value) && strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}

func validOIDCProvider(p OIDCProvider, devMode bool) bool {
	u, err := url.Parse(p.Issuer)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !providerText(p.Issuer, 2048) {
		return false
	}
	if u.Scheme != "https" {
		ip := net.ParseIP(u.Hostname())
		if !devMode || u.Scheme != "http" || u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return false
		}
	}
	if !providerText(p.ClientID, 256) || !filepath.IsAbs(p.ClientSecretFile) || p.RootCAFile != "" && !filepath.IsAbs(p.RootCAFile) || len(p.Scopes) > 16 {
		return false
	}
	for _, scope := range p.Scopes {
		if !providerText(scope, 128) || strings.Contains(scope, " ") {
			return false
		}
	}
	return true
}

func validLDAPProvider(p LDAPProvider) bool {
	host, port, err := net.SplitHostPort(p.Host)
	number, portErr := strconv.Atoi(port)
	if err != nil || portErr != nil || number < 1 || number > 65535 || !providerText(host, 253) || strings.ContainsAny(host, "@/?# ") {
		return false
	}
	if !providerText(p.BindDN, 2048) || !filepath.IsAbs(p.BindPasswordFile) || p.RootCAFile != "" && !filepath.IsAbs(p.RootCAFile) {
		return false
	}
	search := p.UserSearch
	return providerText(search.BaseDN, 2048) && providerText(search.IDAttr, 128) && providerText(search.EmailAttr, 128) && providerText(search.NameAttr, 128) && (search.Filter == "" || providerText(search.Filter, 2048))
}
