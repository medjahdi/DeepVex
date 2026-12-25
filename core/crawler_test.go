// Developed by @medjahdi
// This project is made for the security community.

package core

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeWeb is a proxy that answers for every host name, so crawls can be tested
// without touching the network
type fakeWeb struct {
	pages map[string]string // "host/path" -> body, or "-> URL" to redirect
	catch string            // body for unknown paths, 404 if empty
	slow  map[string]time.Duration

	mu       sync.Mutex
	requests map[string]http.Header
}

func (f *fakeWeb) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Host + r.URL.Path
	f.mu.Lock()
	f.requests[key] = r.Header.Clone()
	f.mu.Unlock()

	time.Sleep(f.slow[key])
	body, found := f.pages[key]
	if target, redirect := strings.CutPrefix(body, "-> "); redirect {
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	if !found {
		if f.catch == "" {
			http.NotFound(w, r)
			return
		}
		body = f.catch
	}
	w.Header().Set("Content-Type", "text/html")
	io.WriteString(w, body)
}

func (f *fakeWeb) requested(key string) bool {
	_, found := f.requests[key]
	return found
}

func crawl(t *testing.T, web *fakeWeb, config Config) []Result {
	t.Helper()
	web.requests = make(map[string]http.Header)
	server := httptest.NewServer(web)
	defer server.Close()

	config.Proxy = server.URL
	config.OutputFile = filepath.Join(t.TempDir(), "out.json")
	config.JSONOutput, config.Quiet = true, true
	config.Concurrent, config.Timeout = 5, 10
	if config.MaxDepth == 0 {
		config.MaxDepth = 4
	}
	crawler, err := NewCrawler(config)
	if err != nil {
		t.Fatal(err)
	}
	crawler.Run()

	data, err := os.ReadFile(config.OutputFile)
	if err != nil {
		t.Fatal(err)
	}
	var results []Result
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var result Result
		if line != "" {
			if err := json.Unmarshal([]byte(line), &result); err != nil {
				t.Fatal(err)
			}
			results = append(results, result)
		}
	}
	return results
}

func urlsOf(results []Result, kind string) map[string]bool {
	urls := make(map[string]bool)
	for _, result := range results {
		if result.Type == kind {
			urls[result.URL] = true
		}
	}
	return urls
}

func TestCrawlStaysInScope(t *testing.T) {
	pages := map[string]string{
		"example.com/": `<a href="http://evil.test/link">1</a><a href="/out">2</a><a href="http://api.example.com/v">3</a>
			<script src="http://cdn.test/lib.js"></script><script>fetch("//evil.test/ajax")</script>
			<script>navigator.serviceWorker.register("http://evil.test/worker.js")</script>`,
		"example.com/out":   "-> http://evil.test/redirect",
		"api.example.com/v": "ok",
		"cdn.test/lib.js":   `var a="http://evil.test/from-js"; //# sourceMappingURL=http://evil.test/lib.map`,
	}
	for _, subs := range []bool{false, true} {
		web := &fakeWeb{pages: pages}
		crawl(t, web, Config{URL: "http://example.com", IncludeSubs: subs, DeepAnalysis: true, Cookie: "session=1", Headers: []string{"X-Token: 2"}})

		for key, header := range web.requests {
			if strings.HasPrefix(key, "evil.test") {
				t.Errorf("subs %v: requested out-of-scope %s", subs, key)
			}
			if strings.HasPrefix(key, "cdn.test") && (header.Get("Cookie") != "" || header.Get("X-Token") != "") {
				t.Errorf("subs %v: credentials sent to %s", subs, key)
			}
		}
		if !web.requested("example.com/out") || !web.requested("cdn.test/lib.js") {
			t.Errorf("subs %v: in-scope page or page script not requested", subs)
		}
		if web.requested("api.example.com/v") != subs {
			t.Errorf("subs %v: api.example.com requested = %v", subs, !subs)
		}
	}
}

func TestCrawlFindsLinksInJavaScriptOnWWW(t *testing.T) {
	web := &fakeWeb{pages: map[string]string{
		"www.example.co.uk/":       `<script src="/app.js"></script>`,
		"www.example.co.uk/app.js": `go("/hidden/route")`,
	}}
	results := crawl(t, web, Config{URL: "http://www.example.co.uk/", Cookie: "session=1", Headers: []string{"X-Token: 2"}})

	if !urlsOf(results, "linkfinder")["http://www.example.co.uk/hidden/route"] {
		t.Error("link in JavaScript not reported")
	}
	for _, key := range []string{"www.example.co.uk/", "www.example.co.uk/app.js", "www.example.co.uk/hidden/route"} {
		if header := web.requests[key]; header.Get("Cookie") != "session=1" || header.Get("X-Token") != "2" {
			t.Errorf("%s requested without the cookie and header", key)
		}
	}
}

func TestCrawlResolvesRelativeLinks(t *testing.T) {
	web := &fakeWeb{pages: map[string]string{
		"example.com/":                `<a href="/docs/index.html">1</a>`,
		"example.com/docs/index.html": `<a href="page2.html">2</a>`,
	}}
	crawl(t, web, Config{URL: "http://example.com/"})
	if !web.requested("example.com/docs/page2.html") || web.requested("example.com/page2.html") {
		t.Error("relative link resolved against the wrong page")
	}
}

func TestCrawlWaitsForPagesFoundInSlowScripts(t *testing.T) {
	web := &fakeWeb{
		pages: map[string]string{
			"example.com/":             `<script src="/slow.js"></script>`,
			"example.com/slow.js":      `go("/hidden/route")`,
			"example.com/hidden/route": `<a href="/last">x</a>`,
			"example.com/last":         "end",
		},
		slow: map[string]time.Duration{
			"example.com/slow.js":      300 * time.Millisecond,
			"example.com/hidden/route": 300 * time.Millisecond,
			"example.com/last":         300 * time.Millisecond,
		},
	}
	results := crawl(t, web, Config{URL: "http://example.com/"})
	if !web.requested("example.com/last") || !urlsOf(results, "href")["http://example.com/last"] {
		t.Error("crawl ended before every page was loaded")
	}
}

func TestBackupFilesAreConfirmed(t *testing.T) {
	pages := map[string]string{
		"example.com/":               `<a href="/config.php?x=1">1</a>`,
		"example.com/config.php":     "page",
		"example.com/config.php.bak": "old source",
		"example.com/config.php.old": "-> http://example.com/",
	}
	results := crawl(t, &fakeWeb{pages: pages}, Config{URL: "http://example.com/", DeepAnalysis: true})
	found := urlsOf(results, "backup-probe")
	if len(found) != 1 || !found["http://example.com/config.php.bak"] {
		t.Errorf("got %v, want only config.php.bak", found)
	}

	// A server that answers 200 to everything proves nothing
	results = crawl(t, &fakeWeb{pages: pages, catch: "app"}, Config{URL: "http://example.com/", DeepAnalysis: true})
	if found := urlsOf(results, "backup-probe"); len(found) != 0 {
		t.Errorf("reported %v on a catch-all server", found)
	}
}

func TestUserAgentChoiceWinsOverRotation(t *testing.T) {
	web := &fakeWeb{pages: map[string]string{"example.com/": "ok"}}
	crawl(t, web, Config{URL: "http://example.com/", StealthMode: true, UserAgent: "program-id"})
	if got := web.requests["example.com/"].Get("User-Agent"); got != "program-id" {
		t.Errorf("User-Agent = %q", got)
	}
}

func TestNewCrawlerRejectsBadInput(t *testing.T) {
	for _, config := range []Config{
		{URL: "example.com"},
		{URL: "ftp://example.com"},
		{URL: "http://example.com", Headers: []string{"no colon"}},
		{URL: "http://example.com", Proxy: "http://bad host"},
	} {
		if _, err := NewCrawler(config); err == nil {
			t.Errorf("%+v accepted", config)
		}
	}
}

type countingTransport struct {
	mu    sync.Mutex
	hosts map[string]int
}

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hosts[r.URL.Host]++
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("[]")), Request: r}, nil
}

func TestOnlySelectedSourcesAreQueried(t *testing.T) {
	transport := &countingTransport{hosts: make(map[string]int)}
	sources := NewExternalSources(nil, false)
	sources.client.Transport = transport
	sources.Fetch("example.com", SourceSelection{Wayback: true})
	if len(transport.hosts) != 1 || transport.hosts["web.archive.org"] != 1 {
		t.Errorf("queried %v, want only web.archive.org", transport.hosts)
	}
}
