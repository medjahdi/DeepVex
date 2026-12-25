// Developed by @medjahdi
// This project is made for the security community.

package core

import (
	"net/url"
	"regexp"
	"strings"
	"sync"
)

var (
	awsS3Patterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)[a-z0-9.\-_]+\.s3\.amazonaws\.com`),
		regexp.MustCompile(`(?i)s3://[a-z0-9.\-_]+`),
		regexp.MustCompile(`(?i)s3-[a-z0-9-]+\.amazonaws\.com/[a-z0-9.\-_]+`),
		regexp.MustCompile(`(?i)s3\.amazonaws\.com/[a-z0-9.\-_]+`),
	}
	staticExts = []string{".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg",
		".ico", ".woff", ".woff2", ".ttf", ".eot", ".mp3", ".mp4", ".webp", ".webm"}
	skipPaths = []string{"/static/", "/assets/", "/images/", "/img/", "/css/",
		"/js/", "/fonts/", "/media/", "/_next/", "/webpack/", "/node_modules/"}
)

// StringSet is a thread-safe set for string deduplication
type StringSet struct {
	items map[string]bool
	mu    sync.RWMutex
}

// NewStringSet creates a new StringSet
func NewStringSet() *StringSet {
	return &StringSet{
		items: make(map[string]bool),
	}
}

// Add adds a string to the set, returns true if it was new
func (s *StringSet) Add(item string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.items[item] {
		return false
	}
	s.items[item] = true
	return true
}

// Contains checks if an item exists in the set
func (s *StringSet) Contains(item string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.items[item]
}

// NormalizeURL resolves a link and removes its fragment. It returns "" for
// anything that is not an HTTP(S) URL.
func NormalizeURL(baseURL *url.URL, href string) string {
	href = strings.TrimSpace(href)
	if href == "" || strings.HasPrefix(href, "#") {
		return ""
	}

	parsed, err := url.Parse(href)
	if err != nil {
		return ""
	}

	resolved := baseURL.ResolveReference(parsed)
	if (resolved.Scheme != "http" && resolved.Scheme != "https") || resolved.Host == "" {
		return ""
	}
	resolved.Fragment = ""

	return resolved.String()
}

// GetExtension extracts the file extension from a URL
func GetExtension(urlStr string) string {
	parsed, err := url.Parse(urlStr)
	if err != nil {
		return ""
	}
	path := parsed.Path
	if idx := strings.LastIndex(path, "."); idx != -1 {
		return strings.ToLower(path[idx:])
	}
	return ""
}

// IsValidURL checks if a URL is valid HTTP/HTTPS
func IsValidURL(urlStr string) bool {
	parsed, err := url.Parse(urlStr)
	if err != nil {
		return false
	}
	return parsed.Scheme == "http" || parsed.Scheme == "https"
}

// GetSubdomains extracts subdomains from response body
func GetSubdomains(body, domain string) []string {
	var subdomains []string
	re := regexp.MustCompile(`(?i)(?:[a-z0-9][-a-z0-9]*\.)+` + regexp.QuoteMeta(domain) + `\b`)
	matches := re.FindAllString(body, -1)

	seen := make(map[string]bool)
	for _, match := range matches {
		sub := strings.ToLower(match)
		if !seen[sub] {
			seen[sub] = true
			subdomains = append(subdomains, sub)
		}
	}
	return subdomains
}

// GetAWSS3Buckets extracts AWS S3 bucket names from response body
func GetAWSS3Buckets(body string) []string {
	var buckets []string

	seen := make(map[string]bool)
	for _, pattern := range awsS3Patterns {
		matches := pattern.FindAllString(body, -1)
		for _, match := range matches {
			if !seen[match] {
				seen[match] = true
				buckets = append(buckets, match)
			}
		}
	}
	return buckets
}

// Unique returns unique strings from a slice
func Unique(items []string) []string {
	seen := make(map[string]bool)
	var result []string
	for _, item := range items {
		if !seen[item] {
			seen[item] = true
			result = append(result, item)
		}
	}
	return result
}

// IsInterestingPath checks if a URL path is worth probing for backups
func IsInterestingPath(urlStr string) bool {
	parsed, err := url.Parse(urlStr)
	if err != nil {
		return false
	}

	path := strings.ToLower(parsed.Path)

	for _, ext := range staticExts {
		if strings.HasSuffix(path, ext) {
			return false
		}
	}

	for _, skip := range skipPaths {
		if strings.Contains(path, skip) {
			return false
		}
	}

	if path == "" || path == "/" {
		return false
	}

	return true
}
