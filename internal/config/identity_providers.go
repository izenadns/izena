package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// IdentityProvidersConfig configures the embedded Dex connectors.
type IdentityProvidersConfig struct {
	OIDC                *OIDCProvider `json:"oidc,omitempty"`
	LDAP                *LDAPProvider `json:"ldap,omitempty"`
	PasswordMethodOrder []string      `json:"-"`
}

func (c IdentityProvidersConfig) validateStructure(allowLoopback bool) error {
	if !validPasswordMethodOrder(c.PasswordMethodOrder) {
		return configError(EnvAuthMethodOrder, ErrInvalid)
	}
	if c.PasswordMethodOrder != nil && len(c.PasswordMethodOrder) == 0 && c.OIDC == nil ||
		slices.Contains(c.PasswordMethodOrder, "ldap") && c.LDAP == nil {
		return configError(EnvAuthMethodOrder, ErrConflict)
	}
	if c.OIDC != nil && !validOIDCProvider(*c.OIDC, allowLoopback) || c.LDAP != nil && !validLDAPProvider(*c.LDAP) {
		return configError(EnvIdentityProvidersFile, ErrInvalid)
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

type OIDCProvider struct {
	Issuer           string   `json:"issuer"`
	ClientID         string   `json:"client_id"`
	ClientSecretFile string   `json:"client_secret_file"`
	RootCAFile       string   `json:"root_ca_file,omitempty"`
	Scopes           []string `json:"scopes,omitempty"`
	GroupsClaim      string   `json:"groups_claim,omitempty"`
	ClientSecret     Secret   `json:"-"`
}

type LDAPProvider struct {
	Host             string           `json:"host"`
	StartTLS         bool             `json:"start_tls,omitempty"`
	RootCAFile       string           `json:"root_ca_file,omitempty"`
	BindDN           string           `json:"bind_dn"`
	BindPasswordFile string           `json:"bind_password_file"`
	UserSearch       LDAPUserSearch   `json:"user_search"`
	GroupSearch      *LDAPGroupSearch `json:"group_search,omitempty"`
	BindPassword     Secret           `json:"-"`
}

type LDAPUserSearch struct {
	BaseDN    string `json:"base_dn"`
	Filter    string `json:"filter,omitempty"`
	IDAttr    string `json:"id_attr"`
	EmailAttr string `json:"email_attr"`
	NameAttr  string `json:"name_attr"`
}

type LDAPGroupSearch struct {
	BaseDN       string                 `json:"base_dn"`
	Filter       string                 `json:"filter,omitempty"`
	NameAttr     string                 `json:"name_attr"`
	UserMatchers []LDAPGroupUserMatcher `json:"user_matchers"`
}

type LDAPGroupUserMatcher struct {
	UserAttr  string `json:"user_attr"`
	GroupAttr string `json:"group_attr"`
}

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
		if errors.Is(err, errSecretFileTooLarge) {
			return IdentityProvidersConfig{}, configError(EnvIdentityProvidersFile, ErrInvalid)
		}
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
	if providers.OIDC != nil {
		providers.OIDC.ClientSecret, err = readCredential(providers.OIDC.ClientSecretFile, EnvIdentityProvidersFile, read, 1, maxSecretFileBytes)
		if err != nil {
			return providers, err
		}
	}
	if providers.LDAP != nil && slices.Contains(providers.EffectivePasswordMethodOrder(), "ldap") {
		providers.LDAP.BindPassword, err = readCredential(providers.LDAP.BindPasswordFile, EnvIdentityProvidersFile, read, 1, maxSecretFileBytes)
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
	if !providerText(p.ClientID, 256) || !filepath.IsAbs(p.ClientSecretFile) || p.RootCAFile != "" && !filepath.IsAbs(p.RootCAFile) || len(p.Scopes) > 16 || p.GroupsClaim != "" && !providerText(p.GroupsClaim, 128) {
		return false
	}
	for _, scope := range p.Scopes {
		if !providerText(scope, 128) || strings.Contains(scope, " ") || scope == "offline_access" {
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
	if !providerText(search.BaseDN, 2048) || !providerText(search.IDAttr, 128) || !providerText(search.EmailAttr, 128) || !providerText(search.NameAttr, 128) || search.Filter != "" && !providerText(search.Filter, 2048) {
		return false
	}
	groups := p.GroupSearch
	if groups == nil {
		return true
	}
	return providerText(groups.BaseDN, 2048) && providerText(groups.NameAttr, 128) &&
		(groups.Filter == "" || providerText(groups.Filter, 2048)) && len(groups.UserMatchers) > 0 &&
		!slices.ContainsFunc(groups.UserMatchers, func(matcher LDAPGroupUserMatcher) bool {
			return !providerText(matcher.UserAttr, 128) || !providerText(matcher.GroupAttr, 128)
		})
}
