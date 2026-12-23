package scan

import "regexp"

var (
	// URL checks that only look at the scheme.
	schemeCheckRes = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(?:startswith|starts_with\?|start_with\?|startsWith|hasprefix|str_starts_with|strstarts)\s*\(?[^\n]*?["']https?`),
		regexp.MustCompile(`(?:\^|\\A)https?`),
		regexp.MustCompile(`(?i)\bindex(?:of)?\s*\(\s*["']https?://["']\s*\)\s*(?:===?|==)\s*0`),
	}

	// Something that looks at where the URL points.
	guardRe = regexp.MustCompile(`(?i)(is_private|isprivate|is_loopback|isloopback|is_link_local|islinklocal|is_reserved|is_global|isglobal|is_multicast|is_unspecified|` +
		`ip_address|ipaddress|ipaddr|parseip|parse_ip|netip\.|lookupip|lookup_ip|getaddrinfo|gethostbyname|dns\.lookup|resolve4|resolve6|` +
		`\bprivate_?(?:ip|host|net|addr|address|range)|is_?private|loopback|link[-_ ]?local|localhost|127\.\d|169\.254|0\.0\.0\.0|::1\b|metadata_?(?:ip|service|server)|169\.254\.169\.254|internal_?(?:ip|host|net|addr|address|url)|is_?internal|intranet|` +
		`allow_?list|allowed_?(?:hosts?|domains?|origins?)|white_?list|deny_?list|block_?list|blocked_?(?:host|ip|addr|address|url)|ssrf|` +
		`is_?(?:safe|allowed|public)_?(?:url|host|ip|addr)\s*\(|(?:safe|allowed|public)_?(?:url|host|ip)\s*\(|check_?(?:url|host)\s*\(|validate_?(?:url|host|ip|addr|address|destination)\b|verify_?(?:url|host)\s*\(|` +
		`url_?(?:guard|filter|policy)|host_?(?:allowed|check)|allowedhosts|blockedhosts|is_?local_?(?:host|ip|addr)|is_?internal_?(?:host|ip)|is_?blocked)`)

	// Names that suggest a value holds a URL or host.
	urlNameRe = regexp.MustCompile(`(?i)(url|uri|href|link|endpoint|webhook|callback|target|dest|location|feed|avatar|remote|proxy|host)`)

	// Outbound request calls whose redirect behaviour matters.
	fetchRes = map[lang][]*regexp.Regexp{
		langPy: {
			regexp.MustCompile(`\brequests\.(?:get|post|put|patch|delete|head|options|request)\s*\(`),
			regexp.MustCompile(`\b(?:session|sess|client|http)\.(?:get|post|put|patch|delete|head|request)\s*\(`),
			regexp.MustCompile(`\b(?:urllib\.request\.)?urlopen\s*\(`),
			regexp.MustCompile(`\bhttpx\.(?:get|post|put|patch|delete|head|request|stream)\s*\(`),
			regexp.MustCompile(`\burlretrieve\s*\(`),
		},
		langJS: {
			regexp.MustCompile(`(^|[^.\w])fetch\s*\(`),
			regexp.MustCompile(`\baxios(?:\.(?:get|post|put|patch|delete|head|request))?\s*\(`),
			regexp.MustCompile(`\bgot(?:\.(?:get|post|put|patch|delete|head|stream))?\s*\(`),
			regexp.MustCompile(`\bky(?:\.(?:get|post))?\s*\(`),
			regexp.MustCompile(`\b(?:https?|needle)\.get\s*\(`),
		},
		langGo: {
			regexp.MustCompile(`\bhttp\.(?:Get|Post|Head|PostForm)\s*\(`),
			regexp.MustCompile(`\b\w*(?:client|Client|http|hc|c)\.(?:Get|Post|Head|Do|PostForm)\s*\(`),
		},
		langPHP: {
			regexp.MustCompile(`\bcurl_exec\s*\(`),
			regexp.MustCompile(`\$(?:client|http|httpClient|http_client|guzzle|curl|api|rest)\w*->(?:get|post|request|send|head|put)\s*\(`),
			regexp.MustCompile(`\bwp_remote_(?:get|post|request)\s*\(`),
		},
		langRuby: {
			regexp.MustCompile(`\bNet::HTTP\.(?:get|get_response|post|start)\b`),
			regexp.MustCompile(`(?:^|[^=!<>\w.])(?:URI\.)?open(?:_uri)?(?:\s*\(|\s+["'A-Za-z_@])`),
			regexp.MustCompile(`\b(?:Faraday|HTTParty|RestClient)\.(?:get|post|put)\b`),
		},
		langJava: {
			regexp.MustCompile(`\.openConnection\s*\(`),
			regexp.MustCompile(`\.openStream\s*\(`),
			regexp.MustCompile(`\.send\s*\(`),
		},
		langCS: {
			regexp.MustCompile(`\.(?:GetAsync|GetStringAsync|PostAsync|SendAsync|GetStreamAsync)\s*\(`),
		},
	}

	// Redirects explicitly turned off.
	redirectOffRes = map[lang]*regexp.Regexp{
		langPy:   regexp.MustCompile(`(?i)allow_redirects\s*=\s*False|follow_redirects\s*=\s*False|max_redirects\s*=\s*0|NoRedirect|HTTPRedirectHandler|redirect_request`),
		langJS:   regexp.MustCompile(`(?i)redirect\s*:\s*["'](?:manual|error)["']|maxRedirects\s*:\s*0|followRedirects?\s*:\s*false|max_redirects\s*:\s*0|beforeRedirect|onRedirect|maxRedirections\s*:\s*0`),
		langGo:   regexp.MustCompile(`CheckRedirect|ErrUseLastResponse`),
		langPHP:  regexp.MustCompile(`(?i)allow_redirects["']?\s*(?:=>|:)\s*(?:false|0)|CURLOPT_FOLLOWLOCATION\s*(?:,|=>)\s*(?:false|0)|max_redirects["']?\s*=>\s*0|follow_location["']?\s*=>\s*false|on_redirect`),
		langRuby: regexp.MustCompile(`(?i)follow_redirects:?\s*(?:=>)?\s*false|max_redirects:?\s*(?:=>)?\s*0|redirect[:(]\s*false`),
		langJava: regexp.MustCompile(`setInstanceFollowRedirects\s*\(\s*false|setFollowRedirects\s*\(\s*false|Redirect\.NEVER|NEVER`),
		langCS:   regexp.MustCompile(`AllowAutoRedirect\s*=\s*false`),
	}

	// Redirects explicitly turned on, for clients that do not follow by default.
	redirectOnRes = map[lang]*regexp.Regexp{
		langPy:   regexp.MustCompile(`follow_redirects\s*=\s*True`),
		langPHP:  regexp.MustCompile(`(?i)CURLOPT_FOLLOWLOCATION\s*(?:,|=>)\s*(?:true|1)`),
		langRuby: regexp.MustCompile(`(?i)follow_redirects:?\s*(?:=>)?\s*true`),
		langJava: regexp.MustCompile(`Redirect\.NORMAL|Redirect\.ALWAYS`),
	}

	// Clients that do not follow redirects unless told to.
	noDefaultFollow = map[lang]*regexp.Regexp{
		langPy:   regexp.MustCompile(`\bhttpx\.`),
		langPHP:  regexp.MustCompile(`\bcurl_exec\s*\(`),
		langRuby: regexp.MustCompile(`\bNet::HTTP\.`),
		langJava: regexp.MustCompile(`\.send\s*\(`),
	}

	// Fetchers that open more than http(s) unless restricted. Group 1 is the first argument.
	multiSchemeRes = map[lang]*regexp.Regexp{
		langPy:   regexp.MustCompile(`\b(?:urllib\.request\.)?(?:urlopen|urlretrieve)\s*\(\s*([^,)]*)`),
		langPHP:  regexp.MustCompile(`\b(?:file_get_contents|fopen|readfile|simplexml_load_file)\s*\(\s*([^,)]*)`),
		langRuby: regexp.MustCompile(`(?:^|[^=!<>\w.])(?:URI\.)?open(?:_uri)?(?:\s*\(\s*|\s+)([^,)]*)`),
	}

	schemeGuardRe = regexp.MustCompile(`(?i)(https?://|\bschemes?\b|protocols?\b|URI::HTTPS?|URI\.parse|urlparse|urlsplit|startswith|start_with\?|str_starts_with|preg_match|\^http)`)

	local4Re  = regexp.MustCompile(`["'](?:localhost|127\.\d+\.\d+\.\d+)["']`)
	loop6Re   = regexp.MustCompile(`(?i)::1\b|0:0:0:0:0:0:0:1|ipv6_?loopback|loopback|is_loopback|isloopback`)
	private4  = regexp.MustCompile(`["'](?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254)`)
	any6Re    = regexp.MustCompile(`(?i)::1|::ffff|fc00|fd00|fe80|64:ff9b|2002:|2001:|ip_?v6|is_private|isprivate|is_loopback|isloopback|is_global|isglobal`)
	listName  = regexp.MustCompile(`(?i)(block|deny|denied|forbid|disallow|ssrf|reject|banned|unsafe)`)
	allowName = regexp.MustCompile(`(?i)(allow|listen|bind|cors|origin|trusted|dev_?hosts|serve)`)

	ignoreRe = regexp.MustCompile(`ssrflint:ignore\s+((?:SF\d{3}[\s,]*)+)`)

	literalRe = regexp.MustCompile(`^\s*[rubfRUBF]{0,2}["']`)
)
