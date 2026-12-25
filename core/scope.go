// Developed by @medjahdi
// This project is made for the security community.

package core

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// ErrOutOfScope is returned for requests to hosts outside the target scope
var ErrOutOfScope = errors.New("out of scope")

// Scope decides which hosts may be requested
type Scope struct {
	host        string
	domain      string
	includeSubs bool
}

// NewScope creates the scope for a target URL. Without subdomains only the
// target host is allowed ("www." is ignored, so example.com and
// www.example.com count as the same host). With subdomains every host under
// the registrable domain is allowed.
func NewScope(target *url.URL, includeSubs bool) *Scope {
	return &Scope{
		host:        cleanHost(target.Hostname()),
		domain:      GetDomain(target),
		includeSubs: includeSubs,
	}
}

// Allows reports whether a URL is in scope
func (s *Scope) Allows(u *url.URL) bool {
	if u == nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	host := cleanHost(u.Hostname())
	if strings.TrimPrefix(host, "www.") == strings.TrimPrefix(s.host, "www.") {
		return true
	}
	return s.includeSubs && (host == s.domain || strings.HasSuffix(host, "."+s.domain))
}

// AllowsURL is Allows for a URL string
func (s *Scope) AllowsURL(urlStr string) bool {
	parsed, err := url.Parse(urlStr)
	return err == nil && s.Allows(parsed)
}

func cleanHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// GetDomain returns the registrable domain of a URL, e.g. example.co.uk for
// shop.example.co.uk. IP addresses and local names are returned unchanged.
func GetDomain(site *url.URL) string {
	host := cleanHost(site.Hostname())
	if net.ParseIP(host) != nil {
		return host
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return host
	}
	return domain
}

// scopedTransport is the single place every crawler request goes through. It
// refuses out-of-scope requests, including redirects, and adds the user's
// cookie and headers to in-scope requests only.
type scopedTransport struct {
	base    http.RoundTripper
	scope   *Scope
	cookie  string
	headers [][2]string
	// scripts holds external scripts loaded by in-scope pages, the only
	// out-of-scope URLs that may be fetched
	scripts *StringSet
}

// RoundTrip implements http.RoundTripper
func (t *scopedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !t.scope.Allows(req.URL) {
		if !t.isPageScript(req) {
			return nil, fmt.Errorf("%w: %s", ErrOutOfScope, req.URL.Host)
		}
		return t.base.RoundTrip(req)
	}

	req = req.Clone(req.Context())
	if t.cookie != "" {
		req.Header.Set("Cookie", t.cookie)
	}
	for _, header := range t.headers {
		if strings.EqualFold(header[0], "Host") {
			req.Host = header[1]
			continue
		}
		req.Header.Set(header[0], header[1])
	}
	return t.base.RoundTrip(req)
}

// isPageScript reports whether a request loads a script used by an in-scope
// page, directly or through a redirect
func (t *scopedTransport) isPageScript(req *http.Request) bool {
	if t.scripts.Contains(req.URL.String()) {
		return true
	}
	if req.Response != nil && req.Response.Request != nil &&
		t.scripts.Contains(req.Response.Request.URL.String()) {
		t.scripts.Add(req.URL.String())
		return true
	}
	return false
}
