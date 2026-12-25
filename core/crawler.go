// Developed by @medjahdi
// This project is made for the security community.

package core

import (
	"crypto/tls"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gocolly/colly/v2"
)

// Config holds crawler configuration
type Config struct {
	URL             string
	MaxDepth        int
	Concurrent      int
	Timeout         int
	Delay           int
	RandomDelay     int // Max random delay for jitter
	UserAgent       string
	Proxy           string
	Cookie          string
	Headers         []string
	OutputFile      string
	JSONOutput      bool
	Quiet           bool
	Verbose         bool
	IncludeSubs     bool
	UseWayback      bool
	UseCommonCrawl  bool
	UseOTX          bool
	DisableRedirect bool
	StealthMode     bool // Enable anti-bot detection evasion
	RandomUA        bool // Use random User-Agents
	DeepAnalysis    bool // Enable deep analysis (API keys, backups, WAF detection)
}

// Crawler is the main web crawler
type Crawler struct {
	config           Config
	collector        *colly.Collector
	jsCollector      *colly.Collector
	backupCollector  *colly.Collector
	output           *Output
	paramAnalyzer    *ParamAnalyzer
	sensitiveChecker *SensitiveChecker
	linkFinder       *LinkFinderExtractor
	externalSources  *ExternalSources
	stealth          *Stealth
	deepAnalyzer     *DeepAnalyzer
	urlSet           *StringSet
	jsSet            *StringSet
	formSet          *StringSet
	backupSet        *StringSet
	scriptSet        *StringSet
	scope            *Scope
	domain           string
	baseURL          *url.URL
	pending          sync.WaitGroup // Running requests
}

// NewCrawler creates a new crawler instance
func NewCrawler(config Config) (*Crawler, error) {
	// Parse base URL
	baseURL, err := url.Parse(config.URL)
	if err != nil {
		return nil, err
	}
	if (baseURL.Scheme != "http" && baseURL.Scheme != "https") || baseURL.Hostname() == "" {
		return nil, errors.New("target must be a full URL such as https://example.com")
	}

	if baseURL.Path == "" {
		baseURL.Path = "/"
	}
	baseURL.Fragment = ""

	// Create output handler
	output, err := NewOutput(config.OutputFile, config.JSONOutput, config.Quiet)
	if err != nil {
		return nil, err
	}

	// Create main collector
	c := colly.NewCollector(
		colly.MaxDepth(config.MaxDepth),
		colly.IgnoreRobotsTxt(),
	)

	// Setup HTTP client
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:    100,
		MaxConnsPerHost: 100,
	}

	// Set proxy if provided
	if config.Proxy != "" {
		proxyURL, err := url.Parse(config.Proxy)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy URL: %w", err)
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}

	// Custom headers, sent to in-scope hosts only
	var headers [][2]string
	for _, header := range config.Headers {
		key, value, found := strings.Cut(header, ":")
		if !found || strings.TrimSpace(key) == "" {
			return nil, fmt.Errorf("invalid header %q, expected \"Name: value\"", header)
		}
		headers = append(headers, [2]string{strings.TrimSpace(key), strings.TrimSpace(value)})
	}

	scope := NewScope(baseURL, config.IncludeSubs)
	scriptSet := NewStringSet()

	client := &http.Client{
		Transport: &scopedTransport{
			base:    transport,
			scope:   scope,
			cookie:  config.Cookie,
			headers: headers,
			scripts: scriptSet,
		},
		Timeout: time.Duration(config.Timeout) * time.Second,
	}

	// Disable redirects if requested
	if config.DisableRedirect {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	c.SetClient(client)

	// Set limits with random delay support
	randomDelay := time.Duration(config.RandomDelay) * time.Millisecond
	c.Limit(&colly.LimitRule{
		DomainGlob:  "*",
		Parallelism: config.Concurrent,
		Delay:       time.Duration(config.Delay) * time.Second,
		RandomDelay: randomDelay,
	})

	// Initialize stealth mode
	stealth := NewStealth(StealthConfig{
		MinDelay:      config.Delay * 1000, // Convert to ms
		MaxDelay:      config.Delay*1000 + config.RandomDelay,
		RandomUA:      config.RandomUA || config.StealthMode,
		RandomHeaders: config.StealthMode,
		StealthMode:   config.StealthMode,
	})

	// Set user agent (will be overridden per-request if RandomUA is enabled)
	if config.UserAgent != "" {
		c.UserAgent = config.UserAgent
	} else if config.RandomUA || config.StealthMode {
		c.UserAgent = stealth.GetRandomUserAgent()
	} else {
		c.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
	}

	// Disallow static resources
	disallowedRegex := regexp.MustCompile(`(?i)\.(png|apng|bmp|gif|ico|jpg|jpeg|svg|tif|tiff|webp|mp3|mp4|wav|webm|woff|woff2|ttf|otf|eot|css)(?:\?|#|$)`)
	c.DisallowedURLFilters = append(c.DisallowedURLFilters, disallowedRegex)

	// Clone for JS processing
	jsCollector := c.Clone()

	// Clone for backup file probing
	backupCollector := c.Clone()

	// Create crawler
	crawler := &Crawler{
		config:           config,
		collector:        c,
		jsCollector:      jsCollector,
		backupCollector:  backupCollector,
		output:           output,
		paramAnalyzer:    NewParamAnalyzer(output),
		sensitiveChecker: NewSensitiveChecker(output),
		linkFinder:       NewLinkFinderExtractor(),
		externalSources:  NewExternalSources(output, config.IncludeSubs),
		stealth:          stealth,
		deepAnalyzer:     NewDeepAnalyzer(output),
		urlSet:           NewStringSet(),
		jsSet:            NewStringSet(),
		formSet:          NewStringSet(),
		backupSet:        NewStringSet(),
		scriptSet:        scriptSet,
		scope:            scope,
		domain:           GetDomain(baseURL),
		baseURL:          baseURL,
	}

	// Setup handlers
	crawler.setupHandlers()
	crawler.setupBackupHandlers()

	return crawler, nil
}

// setupHandlers sets up all colly handlers
func (c *Crawler) setupHandlers() {
	// Stealth mode: set random headers per request
	if c.config.StealthMode || c.config.RandomUA {
		collectors := []*colly.Collector{c.collector, c.jsCollector, c.backupCollector}
		for _, collector := range collectors {
			collector.OnRequest(func(r *colly.Request) {
				// Set random User-Agent per request, unless one was given
				if c.config.UserAgent == "" {
					r.Headers.Set("User-Agent", c.stealth.GetRandomUserAgent())
				}

				// Set browser-like headers in stealth mode
				if c.config.StealthMode {
					for key, value := range c.stealth.GetHeaders(c.domain) {
						r.Headers.Set(key, value)
					}
				}
			})
		}
	}

	// Handle href links
	c.collector.OnHTML("a[href]", func(e *colly.HTMLElement) {
		link := NormalizeURL(e.Request.URL, e.Request.AbsoluteURL(e.Attr("href")))
		if link == "" {
			return
		}

		if c.urlSet.Add(link) {
			c.output.WriteResult(Result{
				Type:       "href",
				URL:        link,
				Source:     e.Request.URL.String(),
				StatusCode: 0,
			})
			if c.scope.AllowsURL(link) {
				c.start(func() { e.Request.Visit(link) })
			}
		}
	})

	// Handle forms
	c.collector.OnHTML("form[action]", func(e *colly.HTMLElement) {
		formURL := e.Request.AbsoluteURL(e.Attr("action"))
		if formURL == "" {
			formURL = e.Request.URL.String()
		}

		if c.formSet.Add(formURL) {
			c.output.WriteResult(Result{
				Type:   "form",
				URL:    formURL,
				Source: e.Request.URL.String(),
			})
		}
	})

	// Handle file upload forms
	c.collector.OnHTML(`input[type="file"]`, func(e *colly.HTMLElement) {
		uploadURL := e.Request.URL.String()
		if c.formSet.Add("upload:" + uploadURL) {
			c.output.WriteResult(Result{
				Type:   "upload-form",
				URL:    uploadURL,
				Source: e.Request.URL.String(),
			})
		}
	})

	// Handle script sources
	c.collector.OnHTML("script[src]", func(e *colly.HTMLElement) {
		jsURL := NormalizeURL(e.Request.URL, e.Request.AbsoluteURL(e.Attr("src")))
		if jsURL != "" && c.jsSet.Add(jsURL) {
			c.output.WriteResult(Result{
				Type:   "js",
				URL:    jsURL,
				Source: e.Request.URL.String(),
			})
			// Pages may load scripts from other hosts, so these are fetched too
			c.scriptSet.Add(jsURL)
			c.start(func() { c.jsCollector.Visit(jsURL) })
		}
	})

	// Handle response
	c.collector.OnResponse(func(r *colly.Response) {
		urlStr := r.Request.URL.String()

		// Output the URL
		if c.config.Verbose {
			c.output.WriteResult(Result{
				Type:       "url",
				URL:        urlStr,
				StatusCode: r.StatusCode,
			})
		}

		// Check for sensitive paths
		for _, result := range c.sensitiveChecker.CheckPath(urlStr) {
			c.output.WriteResult(result)
		}

		// Check response headers
		for _, result := range c.sensitiveChecker.CheckHeaders(urlStr, *r.Headers) {
			c.output.WriteResult(result)
		}

		// Analyze URL parameters
		for _, result := range c.paramAnalyzer.AnalyzeURL(urlStr) {
			c.output.WriteResult(result)
		}

		// Analyze response body
		for _, result := range c.paramAnalyzer.AnalyzeBody(urlStr, r.Body) {
			c.output.WriteResult(result)
		}

		// Deep analysis (if enabled)
		if c.config.DeepAnalysis {
			// Extract API keys and secrets
			for _, result := range c.deepAnalyzer.ExtractAPIKeys(urlStr, r.Body) {
				c.output.WriteResult(result)
			}

			// Detect WAF/CDN
			wafName, wafResults := c.deepAnalyzer.DetectWAF(*r.Headers)
			for _, result := range wafResults {
				c.output.WriteResult(result)
			}
			if wafName != "" && c.config.Verbose {
				Warning("WAF detected: %s", wafName)
			}

			// Extract AJAX endpoints from HTML/JS content
			for _, result := range c.deepAnalyzer.ExtractAJAXEndpoints(urlStr, r.Body) {
				c.output.WriteResult(result)
				// Try to visit the AJAX endpoint
				if result.URL != "" && !strings.HasPrefix(result.URL, "http") {
					resolved := NormalizeURL(r.Request.URL, result.URL)
					c.visit(c.collector, resolved)
				}
			}

			// Find service workers
			for _, result := range c.deepAnalyzer.FindServiceWorker(urlStr, r.Body) {
				c.output.WriteResult(result)
				// Visit service worker scripts
				c.visit(c.jsCollector, NormalizeURL(r.Request.URL, result.URL))
			}

			// Look for backup copies of interesting pages
			c.probeBackups(r.Request.URL)
		}

		// Find subdomains in response
		subdomains := GetSubdomains(string(r.Body), c.domain)
		for _, sub := range subdomains {
			if c.urlSet.Add("subdomain:" + sub) {
				c.output.WriteResult(Result{
					Type:   "subdomain",
					URL:    sub,
					Source: urlStr,
				})
			}
		}

		// Find AWS S3 buckets
		buckets := GetAWSS3Buckets(string(r.Body))
		for _, bucket := range buckets {
			if c.urlSet.Add("aws:" + bucket) {
				c.output.WriteResult(Result{
					Type:   "aws-s3",
					URL:    bucket,
					Source: urlStr,
				})
			}
		}
	})

	// Handle JS response for link finding
	c.jsCollector.OnResponse(func(r *colly.Response) {
		if r.StatusCode >= 400 {
			return
		}

		urlStr := r.Request.URL.String()

		// Extract links from JavaScript
		links := c.linkFinder.ExtractLinks(string(r.Body))
		for _, link := range links {
			resolvedURL := NormalizeURL(r.Request.URL, link)

			// Only output links that are in scope
			if !c.scope.AllowsURL(resolvedURL) || !c.urlSet.Add(resolvedURL) {
				continue
			}

			c.output.WriteResult(Result{
				Type:   "linkfinder",
				URL:    resolvedURL,
				Source: urlStr,
			})

			// Visit if it's a JS file
			ext := GetExtension(resolvedURL)
			if ext == ".js" || ext == ".json" {
				c.visit(c.jsCollector, resolvedURL)
			} else {
				c.visit(c.collector, resolvedURL)
			}
		}

		// Deep analysis for JS files
		if c.config.DeepAnalysis {
			// Extract API keys from JS
			for _, result := range c.deepAnalyzer.ExtractAPIKeys(urlStr, r.Body) {
				c.output.WriteResult(result)
			}

			// Extract AJAX endpoints from JS
			for _, result := range c.deepAnalyzer.ExtractAJAXEndpoints(urlStr, r.Body) {
				c.output.WriteResult(result)
			}

			// Parse source maps
			for _, result := range c.deepAnalyzer.ParseSourceMap(urlStr, r.Body) {
				c.output.WriteResult(result)
				// Visit source map files
				if result.Type == "source-map" && !strings.HasPrefix(result.URL, "data:") {
					c.visit(c.jsCollector, NormalizeURL(r.Request.URL, result.URL))
				}
			}
		}
	})

	// Error handler
	c.collector.OnError(func(r *colly.Response, err error) {
		if r.Request.URL.String() == c.baseURL.String() {
			Error("Could not load the target %s: %v", c.config.URL, err)
		} else if c.config.Verbose {
			Warning("Error visiting %s: %v", r.Request.URL.String(), err)
		}
	})
}

// backupExts are the backup extensions probed for interesting pages
var backupExts = []string{".bak", ".backup", ".old", ".orig", "~", ".swp"}

// start runs a request in the background. Requests are only started by Run or by
// the handlers of a running request, so pending cannot reach zero too early.
func (c *Crawler) start(request func()) {
	c.pending.Add(1)
	go func() {
		defer c.pending.Done()
		request()
	}()
}

// visit requests a URL if it is in scope
func (c *Crawler) visit(collector *colly.Collector, urlStr string) {
	if c.scope.AllowsURL(urlStr) {
		c.start(func() { collector.Visit(urlStr) })
	}
}

// probeBackups looks for backup copies of a page. It first asks for a file that
// cannot exist: if the server answers 200 to that, a 200 for a backup name
// proves nothing and the page is skipped.
func (c *Crawler) probeBackups(page *url.URL) {
	target := *page
	target.RawQuery, target.Fragment = "", ""
	target.RawPath = ""
	target.Path = strings.TrimSuffix(target.Path, "/")
	base := target.String()

	if !IsInterestingPath(base) || !c.scope.Allows(&target) || !c.backupSet.Add(base) {
		return
	}

	ctx := colly.NewContext()
	ctx.Put("backup-base", base)
	control := fmt.Sprintf("%s-%08x%s", base, rand.Uint32(), backupExts[0])
	c.start(func() { c.backupCollector.Request("GET", control, nil, ctx, nil) })
}

// setupBackupHandlers handles the answers to backup probes
func (c *Crawler) setupBackupHandlers() {
	// The made-up file does not exist, so real answers can be trusted
	c.backupCollector.OnError(func(r *colly.Response, err error) {
		base := r.Ctx.Get("backup-base")
		if base == "" || r.StatusCode < 400 || r.StatusCode >= 500 {
			return
		}
		for _, ext := range backupExts {
			backupURL := base + ext
			ctx := colly.NewContext()
			ctx.Put("backup-url", backupURL)
			ctx.Put("backup-source", base)
			c.start(func() { c.backupCollector.Request("GET", backupURL, nil, ctx, nil) })
		}
	})

	c.backupCollector.OnResponse(func(r *colly.Response) {
		// A redirected probe is not a backup file
		backupURL := r.Ctx.Get("backup-url")
		if backupURL == "" || r.StatusCode != http.StatusOK || len(r.Body) == 0 ||
			r.Request.URL.String() != backupURL {
			return
		}
		c.output.WriteResult(Result{
			Type:       "backup-probe",
			URL:        backupURL,
			Source:     r.Ctx.Get("backup-source"),
			Confidence: "Medium",
			StatusCode: r.StatusCode,
		})
	})
}

// Run starts the crawler
func (c *Crawler) Run() {
	PrintBanner()

	Info("Target: %s", c.config.URL)
	Info("Depth: %d | Threads: %d | Timeout: %ds", c.config.MaxDepth, c.config.Concurrent, c.config.Timeout)

	// Start with the target itself
	Info("Starting web crawler...")
	c.visit(c.collector, c.baseURL.String())

	// Fetch from external sources if enabled
	selected := SourceSelection{
		Wayback:     c.config.UseWayback,
		CommonCrawl: c.config.UseCommonCrawl,
		OTX:         c.config.UseOTX,
	}
	if selected != (SourceSelection{}) {
		Info("Fetching from external sources...")
		sourceDomain := c.baseURL.Hostname()
		if c.config.IncludeSubs {
			sourceDomain = c.domain
		}
		externalURLs := c.externalSources.Fetch(sourceDomain, selected)
		Success("Fetched %d unique URLs from external sources", len(externalURLs))

		for _, extURL := range externalURLs {
			if c.scope.AllowsURL(extURL) && c.urlSet.Add(extURL) {
				c.output.WriteResult(Result{
					Type:   "external",
					URL:    extURL,
					Source: "external-sources",
				})
				c.visit(c.collector, extURL)
			}
		}
	}

	// Wait for completion
	c.pending.Wait()

	Success("Crawling complete!")
	c.output.Close()
}
