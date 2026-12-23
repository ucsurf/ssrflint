# Changelog

## 0.1.0 - 2026-12-23

- Reads Python, JavaScript, TypeScript, Go, PHP, Ruby, Java, Kotlin and C#
  source files offline.
- Five rules, SF001 to SF005: scheme-only URL checks, redirects followed after
  a destination check, blocklists without the IPv6 loopback, IPv4-only
  blocklists of private ranges, and multi-scheme fetchers given a URL without
  a scheme check.
- Output as text, JSON or SARIF 2.1.0 with line and column. Exit 0 clean, 1
  findings, 2 tool error.
- `--strict` turns warnings into failures, `--disable` skips rules, and a
  `ssrflint:ignore SF001` comment silences one finding.
- Test files and directories such as `tests/`, `spec/` and `*_test.go` are
  skipped when a directory is scanned.
