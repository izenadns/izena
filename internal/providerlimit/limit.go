// Package providerlimit defines per-origin request budgets for upstream services.
package providerlimit

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

type Limit struct {
	Rate  int `json:"rate"`
	Burst int `json:"burst"`
}

func (l Limit) Valid() bool {
	return l.Rate >= 1 && l.Rate <= 10000 && l.Burst >= 1 && l.Burst <= 10000
}

type Limits map[string]Limit

// Parse accepts only canonical origin keys and the wildcard default.
func Parse(raw string) (Limits, bool) {
	var limits Limits
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&limits) != nil || limits == nil || decoder.Decode(new(any)) != io.EOF {
		return nil, false
	}
	for origin, limit := range limits {
		if !limit.Valid() {
			return nil, false
		}
		if origin == "*" {
			continue
		}
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "https" && u.Scheme != "http" || Origin(u) != origin {
			return nil, false
		}
	}
	return limits, true
}

func (l Limits) For(origin string, suggested *Limit) Limit {
	if v, ok := l[origin]; ok {
		return v
	}
	if v, ok := l["*"]; ok {
		return v
	}
	if suggested != nil {
		return *suggested
	}
	return Limit{Rate: 100, Burst: 20}
}

// Origin ignores paths, credentials and connection IDs. Collapse default
// ports, case, internationalized hostnames and alternate IP spellings.
func Origin(u *url.URL) string {
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	} else {
		// Match net/http. ASCII endpoints have already passed URL validation.
		if strings.IndexFunc(host, func(r rune) bool { return r >= utf8.RuneSelf }) >= 0 {
			host, err = idna.Lookup.ToASCII(host)
			if err != nil {
				return ""
			}
		}
		host = strings.TrimSuffix(strings.ToLower(host), ".")
		if host == "" {
			return ""
		}
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return ""
		}
		port = strconv.Itoa(int(n))
	}
	defaultPort := u.Scheme == "http" && port == "80" || u.Scheme == "https" && port == "443"
	if port != "" && !defaultPort {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return (&url.URL{Scheme: u.Scheme, Host: host}).String()
}

type Store interface {
	AdmitProvider(context.Context, string, time.Duration, int) (time.Duration, bool, error)
	ProviderDelay(context.Context, string, time.Duration, int) (time.Duration, bool, error)
	BlockProvider(context.Context, string, time.Duration, time.Time) (time.Duration, error)
}

// Deferred describes a request stopped before dispatch or explicitly rejected.
// A later readback failure must still preserve the mutation's uncertain outcome.
type Deferred struct {
	RetryAfter time.Duration
	Upstream   bool
}

func (d *Deferred) Error() string {
	if d.Upstream {
		return "provider rate limited"
	}
	return "provider busy"
}
