# DeepVex

```
    ____                 _    __         
   / __ \___  ___  ____ | |  / /__  _  __
  / / / / _ \/ _ \/ __ \| | / / _ \| |/_/
 / /_/ /  __/  __/ /_/ /| |/ /  __/>  <  
/_____/\___/\___/ .___/ |___/\___/_/|_|  
               /_/                        
```

**Advanced Web Reconnaissance Tool**

DeepVex is a fast, comprehensive web reconnaissance tool built in Go. Designed for security professionals who need efficient endpoint discovery, parameter analysis, and deep content inspection.

[![test](https://github.com/medjahdi/DeepVex/actions/workflows/test.yml/badge.svg)](https://github.com/medjahdi/DeepVex/actions/workflows/test.yml)

![Screenshot](s2.png)

---

## Features

**Crawling**
- Concurrent crawling with configurable depth, threads and delays
- Endpoints extracted from JavaScript files
- Subdomains and S3 buckets found in responses
- Scope enforced on every request, including redirects

**External sources**
- Wayback Machine, CommonCrawl and AlienVault OTX

**Parameters and forms**
- Sensitive parameters in URLs, hidden form fields and upload forms
- Sensitive paths, headers and HTML comments

**Deep analysis (`--deep`)**
- Secrets: AWS, Google, GitHub, Slack, Stripe, Twilio, Mailgun, Heroku, JWT, private keys and generic keys or passwords, masked in the output
- AJAX, GraphQL and service worker endpoints
- Source maps
- WAF/CDN detection: Cloudflare, AWS, Akamai, Imperva, Sucuri, F5, ModSecurity, Barracuda and Fortinet
- Backup files, reported only when the server really returns one

**Stealth mode (`--stealth`)**
- Rotating User-Agent, browser-like headers and random delays

---

## Installation

Requires Go 1.21 or newer.

```bash
git clone https://github.com/medjahdi/DeepVex.git
cd DeepVex
go build -o deepvex .
```

---

## Usage

**Basic scan**
```bash
./deepvex -u https://target.com
```

**Full reconnaissance**
```bash
./deepvex -u https://target.com -d 3 -t 20 --stealth --deep --all-sources --subs -o results.txt
```

**Behind a login**
```bash
./deepvex -u https://target.com -c "session=abc" -H "X-Api-Version: 2"
```

**Identify yourself to a bug bounty program**
```bash
./deepvex -u https://target.com -a "bugbounty-yourname" -k 1 -t 2
```

**Through a proxy (Burp Suite)**
```bash
./deepvex -u https://target.com -p http://127.0.0.1:8080
```

**JSON output, one object per line**
```bash
./deepvex -u https://target.com --deep --json -o results.json
```

---

## Scope

| Command | Hosts requested |
|---------|-----------------|
| `-u https://example.com` | `example.com` and `www.example.com` |
| `-u https://app.example.com` | `app.example.com` and `www.app.example.com` |
| `-u https://app.example.com --subs` | `example.com` and **all** its subdomains |

- With `--subs`, scope is the whole registered domain, whichever subdomain you start from. If a program lists only some subdomains, scan each one without `--subs`.
- Links to other hosts are listed as `[href]` but never requested, and redirects to them are refused.
- The one exception is scripts: if a page loads a script from another host, such as a CDN, that script is downloaded and analyzed.
- Your cookie and custom headers are only sent to in-scope hosts.
- `robots.txt` is not followed, and TLS certificates are not verified.

---

## Options

| Flag | Description | Default |
|------|-------------|---------|
| `-u, --url` | Target URL, including `http://` or `https://` (required) | - |
| `-d, --depth` | Maximum crawl depth. Pages found in JavaScript or external sources start again at depth 1 | 2 |
| `-t, --threads` | Concurrent requests | 10 |
| `-m, --timeout` | Request timeout (seconds) | 30 |
| `-k, --delay` | Delay between requests, per thread (seconds) | 0 |
| `--random-delay` | Extra random delay, up to this many ms | 0 (2000 with `--stealth`) |
| `-p, --proxy` | Proxy URL for crawling (external sources are queried directly) | - |
| `-c, --cookie` | Cookie string | - |
| `-H, --header` | Custom header, `"Name: value"` (repeatable) | - |
| `-a, --user-agent` | Custom User-Agent, also used with `--stealth` | Chrome |
| `--no-redirect` | Do not follow redirects | false |
| `--stealth` | Random User-Agent, headers and delays | false |
| `--random-ua` | Random User-Agent per request | false |
| `--deep` | Deep analysis. Sends up to 7 extra requests per page to look for backup files | false |
| `--subs` | Include all subdomains (see [Scope](#scope)) | false |
| `--wayback` | Fetch URLs from the Wayback Machine | false |
| `--commoncrawl` | Fetch URLs from CommonCrawl | false |
| `--otx` | Fetch URLs from AlienVault OTX | false |
| `--all-sources` | Fetch from all three sources | false |
| `-o, --output` | Output file path | - |
| `--json` | Write the output file as JSON lines | false |
| `-v, --verbose` | Also show visited URLs and errors | false |
| `-q, --quiet` | Print only warnings and errors | false |
| `--version` | Print the version | - |

---

## Output types

| Type | Description |
|------|-------------|
| `[href]` | HTML links |
| `[form]`, `[upload-form]` | Form actions and file upload pages |
| `[js]` | JavaScript files |
| `[linkfinder]` | In-scope URLs found in JavaScript |
| `[external]` | URLs from external sources |
| `[subdomain]` | Subdomains found in responses |
| `[aws-s3]` | S3 buckets |
| `[sensitive-param]`, `[hidden-field]` | Sensitive URL parameters and hidden form fields |
| `[sensitive-path]`, `[sensitive-header]` | Interesting paths and response headers |
| `[sensitive-comment]`, `[debug-code]` | HTML comments and debug code |
| `[url]` | Visited pages (`--verbose`) |

With `--deep`:

| Type | Description |
|------|-------------|
| `[api-key]` | Secrets, masked. Check `Low` and `Medium` confidence results by hand |
| `[ajax-endpoint]`, `[service-worker]` | Endpoints called from scripts |
| `[source-map]`, `[source-file]` | Source maps and the files they list |
| `[waf-detected]` | WAF or CDN, reported once |
| `[backup-probe]` | Backup file that the server returned |

---

## Development

```bash
go vet ./...
go test -race ./...
```

The tests run against a local fake web, so they never contact a real site.

---

## Changelog

**1.1.0**
- Scope is enforced on every request. `--subs` used to follow links to unrelated domains, and redirects were not checked.
- Private keys, AWS secret keys, passwords and generic API keys are now reported; they were found but dropped.
- Links in JavaScript are found on `www.` sites, and domains such as `example.co.uk` are recognized.
- Relative links are resolved against the page they are on.
- The crawl waits for pages found in slow scripts.
- Cookies and custom headers are sent for JavaScript files, and never to other hosts.
- `[backup-probe]` results are confirmed instead of guessed.
- `--wayback`, `--commoncrawl` and `--otx` query only the source you choose.
- `--stealth` can read pages from servers that support Brotli compression.
- `--version` works without a URL, `--quiet` is quiet, and a target that cannot be loaded is reported.
- The compiled binary is no longer in the repository.

**1.0.0**
- Initial release

---

## Sponsor

If you find this tool useful, consider supporting development:

[Support via PayPal](https://www.paypal.com/ncp/payment/BNSJG52TFE5B2)

---

## Disclaimer

This tool is for authorized security testing only. Always obtain proper permission before scanning any target. The author is not responsible for misuse.

---

## License

MIT License - see LICENSE file for details.

---

**Author:** medjahdi
