package httpserver

import (
	"net/http"
	"net/url"
	"strings"
)

const (
	contentSecurityPolicyHeader = "Content-Security-Policy"
	referrerPolicy              = "strict-origin-when-cross-origin"
)

// SecurityHeaders applies the browser protections shared by the API,
// authentication endpoints, and SPA. Composition supplies the browser policy.
// The optional predicate lets independently rendered Dex pages retain their
// own CSP.
func SecurityHeaders(contentSecurityPolicy, publicURL string, appliesContentSecurityPolicy func(*http.Request) bool) func(http.Handler) http.Handler {
	if contentSecurityPolicy == "" {
		contentSecurityPolicy = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; object-src 'none'"
	}
	secureTransport := isHTTPSOrigin(publicURL)

	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			header := writer.Header()
			if appliesContentSecurityPolicy == nil || appliesContentSecurityPolicy(request) {
				header.Set(contentSecurityPolicyHeader, contentSecurityPolicy)
			}
			header.Set("Cache-Control", "no-store")
			header.Set("Cross-Origin-Opener-Policy", "same-origin")
			header.Set("Cross-Origin-Resource-Policy", "same-origin")
			header.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=(), payment=(), usb=()")
			header.Set("Referrer-Policy", referrerPolicy)
			header.Set("X-Content-Type-Options", "nosniff")
			header.Set("X-Frame-Options", "DENY")
			if secureTransport {
				header.Set("Strict-Transport-Security", "max-age=63072000")
			}
			next.ServeHTTP(writer, request)
		})
	}
}

// IsSameOrigin returns whether an unsafe browser request came from the
// configured public origin. It deliberately derives trust from the canonical
// operator configuration, never from Host, Forwarded, or X-Forwarded-* input.
// Origin is preferred; Referer is a compatibility fallback for browsers that
// omit Origin on form submissions. Requests without either signal fail closed.
func IsSameOrigin(request *http.Request, publicURL string) bool {
	if request == nil {
		return false
	}
	expected, ok := normalizedOrigin(publicURL, false)
	if !ok {
		return false
	}

	origins := request.Header.Values("Origin")
	if len(origins) > 0 {
		if len(origins) != 1 {
			return false
		}
		actual, ok := normalizedOrigin(origins[0], false)
		return ok && actual == expected
	}

	referers := request.Header.Values("Referer")
	if len(referers) != 1 {
		return false
	}
	actual, ok := normalizedOrigin(referers[0], true)
	return ok && actual == expected
}

func isHTTPSOrigin(publicURL string) bool {
	origin, ok := normalizedOrigin(publicURL, false)
	return ok && strings.HasPrefix(origin, "https://")
}

func normalizedOrigin(value string, allowPath bool) (string, bool) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil {
		return "", false
	}
	if !allowPath && (parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/")) {
		return "", false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	hostname := strings.ToLower(parsed.Hostname())
	if hostname == "" {
		return "", false
	}
	port := parsed.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	host := hostname
	if strings.Contains(hostname, ":") {
		host = "[" + hostname + "]"
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host, true
}
