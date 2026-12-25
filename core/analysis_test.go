// Developed by @medjahdi
// This project is made for the security community.

package core

import (
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func mustParse(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestGetDomain(t *testing.T) {
	for raw, want := range map[string]string{
		"https://www.example.com":    "example.com",
		"https://a.b.example.com":    "example.com",
		"https://shop.example.co.uk": "example.co.uk",
		"https://www.example.com.dz": "example.com.dz",
		"https://someone.github.io":  "someone.github.io",
		"http://10.0.0.5:8080":       "10.0.0.5",
		"http://[::1]:8080":          "::1",
		"http://localhost:3000":      "localhost",
		"https://EXAMPLE.com.":       "example.com",
	} {
		if got := GetDomain(mustParse(t, raw)); got != want {
			t.Errorf("GetDomain(%s) = %q, want %q", raw, got, want)
		}
	}
}

func TestScope(t *testing.T) {
	tests := []struct {
		target string
		subs   bool
		url    string
		want   bool
	}{
		{"https://www.example.com", false, "https://www.example.com/a", true},
		{"https://www.example.com", false, "https://example.com/a", true},
		{"https://example.com", false, "https://www.example.com/a", true},
		{"https://example.com", false, "https://api.example.com", false},
		{"https://example.com", true, "https://api.example.com", true},
		{"https://example.com", true, "https://EXAMPLE.com", true},
		{"https://example.com", true, "https://evil.com", false},
		{"https://example.com", true, "https://notexample.com", false},
		{"https://example.com", true, "https://example.com.evil.com", false},
		{"https://example.com", true, "https://example.com@evil.com", false},
		{"https://shop.example.co.uk", true, "https://other.co.uk", false},
		{"https://someone.github.io", true, "https://else.github.io", false},
		{"https://example.com", true, "ftp://example.com", false},
	}
	for _, tt := range tests {
		scope := NewScope(mustParse(t, tt.target), tt.subs)
		if got := scope.AllowsURL(tt.url); got != tt.want {
			t.Errorf("target %s, subs %v: AllowsURL(%s) = %v, want %v", tt.target, tt.subs, tt.url, got, tt.want)
		}
	}
}

func TestNormalizeURL(t *testing.T) {
	base := mustParse(t, "https://example.com/docs/index.html")
	for href, want := range map[string]string{
		"page2.html":         "https://example.com/docs/page2.html",
		"../up#part":         "https://example.com/up",
		"/root":              "https://example.com/root",
		"//cdn.test/x.js":    "https://cdn.test/x.js",
		"#top":               "",
		"JavaScript:void(0)": "",
		"mailto:a@b.c":       "",
		"data:text/plain,x":  "",
	} {
		if got := NormalizeURL(base, href); got != want {
			t.Errorf("NormalizeURL(%s) = %q, want %q", href, got, want)
		}
	}
}

// Samples are assembled at run time so that secret scanners ignore this file
func TestExtractAPIKeys(t *testing.T) {
	chars := strings.Repeat("a1B2", 15)
	tests := []struct{ want, body string }{
		{"AWS Access Key", "id=" + "AKIA" + "ABCDEFGHIJKLMNOP"},
		{"AWS Secret Key", `aws_secret_access_key: "` + chars[:40] + `"`},
		{"Google API Key", "AIza" + chars[:35]},
		{"GitHub Token", "ghp_" + chars[:36]},
		{"GitHub Token", "gho_" + chars[:36]},
		{"Stripe Key", "sk_" + "live_" + chars[:24]},
		{"Heroku API Key", `heroku_key="12345678-1234-1234-1234-123456789abc"`},
		{"Private Key", "-----BEGIN " + "RSA PRIVATE KEY-----"},
		{"Private Key", "-----BEGIN " + "PRIVATE KEY-----"},
		{"Private Key", "-----BEGIN " + "ENCRYPTED PRIVATE KEY-----"},
		{"Generic API Key", `{"api_key":"` + chars[:32] + `"}`},
		{"Generic Secret", `password = "SuperSecret123!"`},
		{"Bearer Token", "Authorization: Bearer " + chars[:30]},
		{"Base64 Encoded", `authData:"` + chars + `=="`},
	}
	for _, tt := range tests {
		results := NewDeepAnalyzer(nil).ExtractAPIKeys("https://example.com", []byte(tt.body))
		if len(results) != 1 || results[0].Parameter != tt.want {
			t.Errorf("%q: got %+v, want one %s", tt.body, results, tt.want)
			continue
		}
		if tt.want != "Private Key" && strings.Contains(tt.body, results[0].Value) {
			t.Errorf("%s was not masked: %s", tt.want, results[0].Value)
		}
	}
}

func TestExtractAPIKeysIgnoresOrdinaryText(t *testing.T) {
	for _, body := range []string{
		"Bearer authentication is required",
		"password: this.state.password,",
		`<input type="password" name="password" placeholder="Your password">`,
		`const secret = getSecret()`,
	} {
		if results := NewDeepAnalyzer(nil).ExtractAPIKeys("u", []byte(body)); len(results) != 0 {
			t.Errorf("%q: unexpected %+v", body, results)
		}
	}
}

func TestTokensWithSameHeaderAreAllReported(t *testing.T) {
	header := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
	body := header + ".eyJzdWIiOiIxIn0.aaaa " + header + ".eyJzdWIiOiIyIn0.bbbb"
	if results := NewDeepAnalyzer(nil).ExtractAPIKeys("u", []byte(body)); len(results) != 2 {
		t.Errorf("got %d tokens, want 2", len(results))
	}
}

func TestDetectWAF(t *testing.T) {
	d := NewDeepAnalyzer(nil)
	if name, _ := d.DetectWAF(http.Header{"Etag": {`"9af5c1"`}}); name != "" {
		t.Errorf("ordinary ETag detected as %s", name)
	}
	cloudflare := http.Header{"Cf-Ray": {"1"}}
	name, first := d.DetectWAF(cloudflare)
	_, second := d.DetectWAF(cloudflare)
	if name != "Cloudflare" || len(first) != 1 || len(second) != 0 {
		t.Errorf("name %q, first %d, second %d; want Cloudflare reported once", name, len(first), len(second))
	}
}

func TestGetSubdomains(t *testing.T) {
	body := "https://a.b.example.com http://API.example.com www.example.community example.com"
	want := []string{"a.b.example.com", "api.example.com"}
	if got := GetSubdomains(body, "example.com"); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestLinkFinderKeepsWholeAPIPath(t *testing.T) {
	got := NewLinkFinderExtractor().ExtractLinks(`x("/api/users/list")`)
	if want := []string{"/api/users/list"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestHiddenFields(t *testing.T) {
	for _, tag := range []string{
		`<input type="hidden" name="auth_token" value="abc">`,
		`<INPUT value='abc' name='auth_token' type='hidden'/>`,
		`<input name=auth_token type=hidden value=abc>`,
	} {
		results := NewParamAnalyzer(nil).AnalyzeBody("u", []byte(tag))
		if len(results) != 1 || results[0].Parameter != "auth_token" || results[0].Value != "abc" {
			t.Errorf("%s: got %+v", tag, results)
		}
	}
}

func TestStealthIsSafeForConcurrentUse(t *testing.T) {
	stealth := NewStealth(StealthConfig{StealthMode: true})
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				stealth.GetHeaders("example.com")
			}
		}()
	}
	wg.Wait()
	// Go only decompresses responses if it chose the encoding itself
	if _, set := stealth.GetHeaders("example.com")["Accept-Encoding"]; set {
		t.Error("Accept-Encoding must be left to the HTTP client")
	}
}
