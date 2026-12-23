package scan

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// scope is a function body, or the lines of a file outside any function.
type scope struct {
	start, end int // 0-based, inclusive
}

var funcStartRes = map[lang]*regexp.Regexp{
	langPy:   regexp.MustCompile(`^(\s*)(?:async\s+)?def\s+\w+`),
	langRuby: regexp.MustCompile(`^(\s*)def\s+\w+`),
	langGo:   regexp.MustCompile(`^func\b`),
	langJS:   regexp.MustCompile(`(?:\bfunction\b|=>\s*\{\s*$|^\s*(?:(?:public|private|protected|static|async|export|default)\s+)*(?:[\w$]+)\s*\([^;]*\)\s*(?::\s*[\w<>\[\]|, .]+)?\{\s*$)`),
	langPHP:  regexp.MustCompile(`\bfunction\b`),
	langJava: regexp.MustCompile(`\)\s*(?:throws [\w, .]+)?\{\s*$`),
	langCS:   regexp.MustCompile(`\)\s*\{\s*$`),
}

func indentOf(s string) int {
	n := 0
	for _, c := range s {
		switch c {
		case ' ':
			n++
		case '\t':
			n += 4
		default:
			return n
		}
	}
	return n
}

func blank(s string) bool { return strings.TrimSpace(s) == "" }

// scopes splits a file into functions. Lines outside functions form their own
// scopes, split at blank lines.
func scopes(lines []string, l lang) []scope {
	n := len(lines)
	inFunc := make([]bool, n)
	var out []scope
	switch l {
	case langPy, langRuby:
		re := funcStartRes[l]
		for i := 0; i < n; i++ {
			m := re.FindStringSubmatch(lines[i])
			if m == nil || inFunc[i] {
				continue
			}
			ind := indentOf(m[1])
			end := i
			for j := i + 1; j < n; j++ {
				if blank(lines[j]) {
					continue
				}
				if indentOf(lines[j]) <= ind {
					if l == langRuby && strings.TrimSpace(lines[j]) == "end" && indentOf(lines[j]) == ind {
						end = j
					}
					break
				}
				end = j
			}
			out = append(out, scope{i, end})
			for k := i; k <= end; k++ {
				inFunc[k] = true
			}
			i = end
		}
	default:
		re := funcStartRes[l]
		for i := 0; i < n; i++ {
			if inFunc[i] || !re.MatchString(lines[i]) {
				continue
			}
			if l == langJS && controlRe.MatchString(lines[i]) {
				continue
			}
			// find the opening brace on this line or the next few lines
			depth, started, end := 0, false, -1
			for j := i; j < n && j < i+2000; j++ {
				o, c := braceCount(lines[j])
				if o > 0 {
					started = true
				}
				depth += o - c
				if started && depth <= 0 {
					end = j
					break
				}
				if !started && j > i+3 {
					break
				}
			}
			if end < 0 {
				continue
			}
			out = append(out, scope{i, end})
			for k := i; k <= end; k++ {
				inFunc[k] = true
			}
			i = end
		}
	}
	// lines outside functions, grouped between blank lines
	start := -1
	for i := 0; i <= n; i++ {
		outside := i < n && !inFunc[i] && !blank(lines[i])
		if outside && start < 0 {
			start = i
		}
		if !outside && start >= 0 {
			out = append(out, scope{start, i - 1})
			start = -1
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].start < out[b].start })
	return out
}

var controlRe = regexp.MustCompile(`^\s*(?:if|for|while|switch|catch|with)\s*\(`)

// braceCount counts braces outside strings.
func braceCount(s string) (int, int) {
	o, c := 0, 0
	var q byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if q != 0 {
			if ch == '\\' {
				i++
				continue
			}
			if ch == q {
				q = 0
			}
			continue
		}
		switch ch {
		case '"', '\'', '`':
			q = ch
		case '{':
			o++
		case '}':
			c++
		}
	}
	return o, c
}

func (s scope) text(lines []string) string {
	return strings.Join(lines[s.start:s.end+1], "\n")
}

func col(line, sub string) int {
	i := strings.Index(line, sub)
	if i < 0 {
		return 1
	}
	return i + 1
}

// File scans one source file. name is the path reported in findings.
func File(name string, data []byte) []Finding {
	l := langOf(name)
	if l == langNone {
		return nil
	}
	raw := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	lines := mask(raw, l)
	var fs []Finding
	add := func(id string, line int, column int, msg string) {
		r, _ := ByID(id)
		fs = append(fs, Finding{ID: id, Name: r.Name, Severity: r.Severity, File: name, Line: line + 1, Column: column, Message: msg})
	}

	scs := scopes(lines, l)
	for _, sc := range scs {
		body := sc.text(lines)
		if sc.end > sc.start {
			// leave out the signature, so a name like fetchCheckUrl( is not a check
			body = strings.Join(lines[sc.start+1:sc.end+1], "\n")
		}
		checkSchemeOnly(sc, lines, body, add)
		checkRedirects(sc, lines, body, l, add)
		checkMultiScheme(sc, lines, body, l, add)
	}
	checkLists(lines, add)

	fs = suppress(fs, raw)
	sort.SliceStable(fs, func(a, b int) bool {
		if fs[a].Line != fs[b].Line {
			return fs[a].Line < fs[b].Line
		}
		return fs[a].ID < fs[b].ID
	})
	return fs
}

// urlLiteralRe matches URL string literals, whose host part says nothing
// about a destination check (a default of http://127.0.0.1:8123, say).
var urlLiteralRe = regexp.MustCompile(`(?i)["'][a-z][a-z0-9+.-]*://[^"']*["']`)

// hasGuard reports whether body shows a destination check.
func hasGuard(body string) bool {
	return guardRe.MatchString(urlLiteralRe.ReplaceAllString(body, "\"\""))
}

// guardedTransportRe matches adapters or transports that check every
// connection, redirects included.
var guardedTransportRe = regexp.MustCompile(`(?i)(guard\w*(?:adapter|transport|connection|pool|dial)|ssrf\w*(?:adapter|transport))`)

type adder func(id string, line, column int, msg string)

func findFetch(lines []string, sc scope, l lang) []int {
	var out []int
	for i := sc.start; i <= sc.end; i++ {
		for _, re := range fetchRes[l] {
			if re.MatchString(lines[i]) {
				out = append(out, i)
				break
			}
		}
	}
	return out
}

// SF001
var (
	rewriteRe   = regexp.MustCompile(`(?i)(?:preg_replace|str_replace|replace(?:all|first)?|\bsub\b|\bgsub\b|\.sub!?)\s*\(`)
	condRe      = regexp.MustCompile(`(?:^|[^\w])(?:if|unless|elif|elsif|when|while|case)(?:[^\w]|$)|\?|&&|\|\||\breturn\b|=>`)
	rejectRe    = regexp.MustCompile(`(?i)\b(?:raise|throw|throws|abort|die|exit|reject\w*|invalid|denied|refus\w*|fail\w*|forbidden)\b|\breturn\s+(?:false|nil|null|none|undefined)\b`)
	validNameRe = regexp.MustCompile(`(?i)(?:func|def|function)?\s*[\w.$]*(?:valid|check|allow|safe|verify|is_?(?:http|url|remote|web))\w*\s*\(`)
)

func checkSchemeOnly(sc scope, lines []string, body string, add adder) {
	if hasGuard(body) {
		return
	}
	fetches := hasFetchAny(lines, sc)
	for i := sc.start; i <= sc.end; i++ {
		line := lines[i]
		if rewriteRe.MatchString(line) {
			continue
		}
		for _, re := range schemeCheckRes {
			m := re.FindString(line)
			if m == "" {
				continue
			}
			if !urlNameRe.MatchString(line) && !strings.Contains(line, "^") && !strings.Contains(line, `\A`) {
				continue
			}
			if !condRe.MatchString(line) {
				continue
			}
			window := strings.Join(lines[i:min(i+4, sc.end+1)], "\n")
			if !(fetches || rejectRe.MatchString(window)) {
				continue
			}
			add("SF001", i, col(line, m), "The URL is only checked for an http:// or https:// prefix here, and nothing in this function checks which host or address it points to. Resolve the host and reject loopback, private and link-local addresses, or allow only known hosts.")
			return
		}
	}
}

func hasFetchAny(lines []string, sc scope) bool {
	for _, l := range []lang{langPy, langJS, langGo, langPHP, langRuby, langJava, langCS} {
		if len(findFetch(lines, sc, l)) > 0 {
			return true
		}
	}
	return false
}

// callText returns the text of a call that starts on line i, joined over up to
// 8 lines so that options on following lines are included.
func callText(lines []string, i, end int) string {
	j := i + 7
	if j > end {
		j = end
	}
	return strings.Join(lines[i:j+1], "\n")
}

// SF002
func checkRedirects(sc scope, lines []string, body string, l lang, add adder) {
	if !hasGuard(body) {
		return
	}
	if redirectOffRes[l].MatchString(body) || guardedTransportRe.MatchString(body) {
		return
	}
	for _, i := range findFetch(lines, sc, l) {
		call := callText(lines, i, sc.end)
		if nd := noDefaultFollow[l]; nd != nil && nd.MatchString(lines[i]) {
			on := redirectOnRes[l]
			if on == nil || !(on.MatchString(call) || on.MatchString(body)) {
				continue
			}
		}
		if !fetchArgIsVariable(lines[i], l) {
			continue
		}
		add("SF002", i, 1+indentOf(lines[i]), "This function checks a URL, then fetches it with a client that follows redirects, and nothing here turns redirects off or checks redirect targets. A checked public URL can redirect to an internal address. Disable redirects or validate every hop.")
		return
	}
}

var defRe = regexp.MustCompile(`^\s*(?:def|function|func)\b`)

var constantRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]*(?:\.|$)`)

var firstArgRe = regexp.MustCompile(`\(\s*([^,)]*)`)

// fetchArgIsVariable is false when the fetched URL is a literal.
func fetchArgIsVariable(line string, l lang) bool {
	m := firstArgRe.FindStringSubmatch(line)
	if m == nil {
		return true
	}
	arg := strings.TrimSpace(m[1])
	if l == langGo && strings.Contains(line, ".Do(") {
		return true
	}
	if l == langPHP && strings.Contains(line, "curl_exec") {
		return true
	}
	return !literalRe.MatchString(arg)
}

// SF005
func checkMultiScheme(sc scope, lines []string, body string, l lang, add adder) {
	re := multiSchemeRes[l]
	if re == nil {
		return
	}
	for i := sc.start; i <= sc.end; i++ {
		m := re.FindStringSubmatch(lines[i])
		if m == nil || defRe.MatchString(lines[i]) {
			continue
		}
		arg := strings.TrimSpace(m[1])
		if arg == "" || literalRe.MatchString(arg) || !urlNameRe.MatchString(arg) || constantRe.MatchString(arg) {
			continue
		}
		if schemeGuardRe.MatchString(body) {
			continue
		}
		add("SF005", i, col(lines[i], strings.TrimSpace(m[0])), fmt.Sprintf("%s is passed to a fetcher that also opens local files and other schemes, and nothing in this function limits it to http or https. Allow only http and https first.", arg))
		return
	}
}

// SF003 and SF004 look at list literals that span one or more lines.
var (
	listOpenRe  = regexp.MustCompile(`[\[{(]`)
	assignRe    = regexp.MustCompile(`^\s*(?:[\w\s,:*<>\[\]]*?\b)?([\w$]+)\s*(?::?=|=|:|=>)\s*[\[{(]`)
	quotedAnyRe = regexp.MustCompile(`["']`)
)

func checkLists(lines []string, add adder) {
	n := len(lines)
	for i := 0; i < n; i++ {
		m := assignRe.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		name := m[1]
		// collect the literal until brackets balance
		depth, end := 0, -1
		for j := i; j < n && j < i+60; j++ {
			for _, c := range lines[j] {
				switch c {
				case '[', '{', '(':
					depth++
				case ']', '}', ')':
					depth--
				}
			}
			if depth <= 0 {
				end = j
				break
			}
		}
		if end < 0 {
			continue
		}
		lit := strings.Join(lines[i:end+1], "\n")
		if !quotedAnyRe.MatchString(lit) {
			i = end
			continue
		}
		blocking := listName.MatchString(name) && !allowName.MatchString(name)
		if !blocking {
			i = end
			continue
		}
		if local4Re.MatchString(lit) && !loop6Re.MatchString(lit) {
			add("SF003", i, 1+indentOf(lines[i]), fmt.Sprintf("%s blocks localhost or 127.0.0.1 but does not list the IPv6 loopback ::1. Check resolved addresses instead of listing host names.", name))
		}
		if len(private4.FindAllString(lit, -1)) >= 2 && !any6Re.MatchString(lit) {
			add("SF004", i, 1+indentOf(lines[i]), fmt.Sprintf("%s lists IPv4 private ranges but no IPv6 ranges, so ::1, fc00::/7, fe80::/10, IPv4-mapped and NAT64 addresses are not covered. Classify resolved addresses instead of matching prefixes.", name))
		}
		i = end
	}
}

// suppress drops findings that have a ssrflint:ignore comment on their line
// or the line above it.
func suppress(fs []Finding, raw []string) []Finding {
	var out []Finding
	for _, f := range fs {
		if ignored(raw, f.Line-1, f.ID) || ignored(raw, f.Line-2, f.ID) {
			continue
		}
		out = append(out, f)
	}
	return out
}

func ignored(raw []string, idx int, id string) bool {
	if idx < 0 || idx >= len(raw) {
		return false
	}
	m := ignoreRe.FindStringSubmatch(raw[idx])
	return m != nil && strings.Contains(m[1], id)
}
