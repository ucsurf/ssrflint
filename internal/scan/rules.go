// Package scan finds weak spots in the way source code guards outbound
// requests: scheme-only URL checks, redirects followed after a check,
// incomplete address blocklists, and non-HTTP schemes passed to fetchers.
package scan

import (
	"path/filepath"
	"strings"
)

// Severity is how serious a finding is.
type Severity int

// Severity levels. Info never fails a run, warnings fail only with --strict.
const (
	Info Severity = iota
	Warning
	Error
)

func (s Severity) String() string {
	switch s {
	case Error:
		return "error"
	case Warning:
		return "warning"
	}
	return "info"
}

// MarshalText makes severities print as words in JSON.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// Rule describes one check.
type Rule struct {
	ID       string
	Name     string
	Severity Severity
	Short    string
	Help     string
}

// Rules lists every check, in id order.
var Rules = []Rule{
	{"SF001", "scheme-only-url-check", Warning,
		"A URL is accepted because it starts with http:// or https://, and nothing checks where it points.",
		"A scheme check says nothing about the destination. http://127.0.0.1/, http://169.254.169.254/ and http://10.0.0.5/ all pass it. Parse the URL, resolve the host, and reject loopback, private, link-local and other internal addresses before connecting, or allow only known hosts."},
	{"SF002", "redirects-followed-after-check", Warning,
		"A URL is checked, and the request that follows it accepts redirects.",
		"A redirect is a new request to a new destination. If the client follows it, a public URL can answer with a redirect to an internal address and skip the check. Turn automatic redirects off for untrusted URLs, or check every redirect target with the same rules."},
	{"SF003", "blocklist-missing-loopback-ipv6", Warning,
		"A list of blocked hosts names localhost or 127.0.0.1 but not the IPv6 loopback ::1.",
		"On hosts with IPv6, ::1 reaches the same local services as 127.0.0.1. A blocklist written as host names or IPv4 addresses misses it, and misses other spellings too. Check the resolved IP address with the language's own classification (loopback, private, link-local) instead of listing names."},
	{"SF004", "blocklist-missing-mapped-ipv6", Warning,
		"A list of blocked addresses covers IPv4 private ranges but no IPv6 addresses.",
		"The same internal host can be reached over IPv6: ::1, unique local fc00::/7, link-local fe80::/10, IPv4-mapped ::ffff:127.0.0.1, and transition forms such as NAT64 64:ff9b::/96 or 6to4 2002::/16. Classify resolved addresses instead of matching prefixes."},
	{"SF005", "non-http-scheme-fetched", Warning,
		"A URL from outside is passed to a fetcher that also opens local files or other schemes.",
		"Fetchers such as urllib, file_get_contents, curl or axios accept more than http and https unless told otherwise. A file:// or other local scheme can turn a fetch into a local file read. Allow only http and https before fetching."},
}

// ByID returns the rule with the given id.
func ByID(id string) (Rule, bool) {
	for _, r := range Rules {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}

// Finding is one reported problem.
type Finding struct {
	ID       string   `json:"rule"`
	Name     string   `json:"name"`
	Severity Severity `json:"severity"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Column   int      `json:"column"`
	Message  string   `json:"message"`
}

type lang int

const (
	langNone lang = iota
	langPy
	langJS
	langGo
	langPHP
	langRuby
	langJava
	langCS
)

// Lang returns the language of a file name, or "" if ssrflint does not read it.
func Lang(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".py", ".pyw":
		return "python"
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts":
		return "javascript"
	case ".go":
		return "go"
	case ".php", ".phtml", ".inc":
		return "php"
	case ".rb", ".rake":
		return "ruby"
	case ".java", ".kt", ".kts":
		return "java"
	case ".cs":
		return "csharp"
	}
	return ""
}

func langOf(name string) lang {
	switch Lang(name) {
	case "python":
		return langPy
	case "javascript":
		return langJS
	case "go":
		return langGo
	case "php":
		return langPHP
	case "ruby":
		return langRuby
	case "java":
		return langJava
	case "csharp":
		return langCS
	}
	return langNone
}

// ---------------------------------------------------------------- masking

// mask replaces the contents of comments with spaces and keeps strings as
// they are. Line structure and byte offsets inside lines stay the same.
func mask(lines []string, l lang) []string {
	out := make([]string, len(lines))
	inBlock := false
	inTriple := byte(0) // python triple quote
	for i, s := range lines {
		b := []byte(s)
		res := make([]byte, len(b))
		copy(res, b)
		j := 0
		for j < len(b) {
			if inBlock {
				if j+1 < len(b) && b[j] == '*' && b[j+1] == '/' {
					res[j], res[j+1] = ' ', ' '
					j += 2
					inBlock = false
					continue
				}
				res[j] = ' '
				j++
				continue
			}
			if inTriple != 0 {
				if j+2 < len(b) && b[j] == inTriple && b[j+1] == inTriple && b[j+2] == inTriple {
					inTriple = 0
					j += 3
					continue
				}
				j++
				continue
			}
			c := b[j]
			// strings
			if c == '"' || c == '\'' || (c == '`' && l == langJS) {
				if l == langPy && j+2 < len(b) && b[j+1] == c && b[j+2] == c {
					inTriple = c
					j += 3
					continue
				}
				q := c
				j++
				for j < len(b) {
					if b[j] == '\\' {
						j += 2
						continue
					}
					if b[j] == q {
						j++
						break
					}
					j++
				}
				continue
			}
			// comments
			switch l {
			case langPy, langRuby:
				if c == '#' {
					for k := j; k < len(b); k++ {
						res[k] = ' '
					}
					j = len(b)
					continue
				}
			case langPHP:
				if c == '#' || (c == '/' && j+1 < len(b) && b[j+1] == '/') {
					for k := j; k < len(b); k++ {
						res[k] = ' '
					}
					j = len(b)
					continue
				}
			default:
				if c == '/' && j+1 < len(b) && b[j+1] == '/' {
					for k := j; k < len(b); k++ {
						res[k] = ' '
					}
					j = len(b)
					continue
				}
			}
			if c == '/' && j+1 < len(b) && b[j+1] == '*' && l != langPy && l != langRuby {
				res[j], res[j+1] = ' ', ' '
				j += 2
				inBlock = true
				continue
			}
			j++
		}
		out[i] = string(res)
	}
	return out
}
