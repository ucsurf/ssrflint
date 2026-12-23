# ssrflint

ssrflint reads source code and points out places where protection against
server-side request forgery (SSRF) is weaker than it looks. It does not try to
prove that a URL comes from a user. It looks for the mistakes that show up again
and again in published SSRF bugs: a URL accepted because it starts with
`http://`, a check that runs once while the HTTP client then follows redirects,
a blocklist of host names that forgets IPv6, and fetchers that also open local
files. It runs offline, prints a short report, and can fail a CI job.

Many projects already have an outbound URL check. The bugs are usually in the
gaps around that check, and those gaps are small pieces of code that a pattern
matcher can see. ssrflint reads Python, JavaScript, TypeScript, Go, PHP, Ruby,
Java, Kotlin and C#.

## Install

```sh
go install github.com/ucsurf/ssrflint/cmd/ssrflint@latest
```

Or from a checkout:

```sh
make build   # writes bin/ssrflint
```

## Usage

```text
ssrflint [flags] [path ...]
```

Each `path` is a file or a directory and defaults to the current directory.
Directories are walked. Test files and test directories (`tests/`, `spec/`,
`__tests__/`, `e2e/`, `*_test.go`, `test_*.py`, `*.spec.ts` and similar) are
skipped, as are `node_modules`, `vendor`, virtualenvs and build output.
Symlinks are not followed.

| Flag | Meaning |
| --- | --- |
| `--format text\|json\|sarif` | Output format. Default is text. |
| `--json` | Same as `--format json`. |
| `--strict` | Warnings count as failures. |
| `--disable SF003,SF004` | Skip these rules. |
| `--list-rules` | Print the rules and exit. |
| `--version` | Print the version. |

Exit codes: `0` nothing that fails, `1` at least one failing finding, `2` the
tool could not run (bad path, unreadable file, bad flag). All rules are
warnings, so without `--strict` a run with findings still exits 0.

## What it checks

| Id | Level | Finding |
| --- | --- | --- |
| SF001 | warning | A URL is accepted because it starts with `http://` or `https://`, the check rejects the URL otherwise, and nothing in the same function looks at the host or address. Code that strips or rewrites the scheme, and helpers that only return true or false, are left alone. |
| SF002 | warning | A function shows a destination check (resolving the host, `ipaddress`, `is_private`, an allowlist or blocklist, a `validate_url` call) and then fetches the URL with a client that follows redirects, without turning redirects off. Clients that do not follow redirects unless told to, such as `httpx` or curl, are reported only when redirects are turned on. Adapters that guard every connection are left alone. |
| SF003 | warning | A list whose name says it blocks or denies hosts contains `localhost` or `127.0.0.1` but not `::1`. |
| SF004 | warning | A list whose name says it blocks or denies addresses contains two or more IPv4 private or link-local ranges and no IPv6 address or range. |
| SF005 | warning | A variable with a URL-like name is passed to `urllib.request.urlopen`, `file_get_contents`, `fopen` or Ruby's `open`, and nothing in the function limits the scheme to http or https. |

The checks work per function. A destination check in a helper that the
function calls is not seen, which is why every rule is a warning and a lead to
review, not a verdict.

## Suppressing a finding

Put a comment on the line of the finding, or the line above it, and say why:

```python
# ssrflint:ignore SF001 the caller resolves and checks the host
if not cover_url.startswith("https://"):
```

A comment names the rules it silences. There is no blanket ignore.

## Demo

A cover download that only checks the scheme:

```text
$ ssrflint testdata/repos/covers
ssrflint 0.1.0
path:  testdata/repos/covers
files: 1

WARN  SF001 scheme-only-url-check (covers.py:5)
      The URL is only checked for an http:// or https:// prefix here, and nothing in this function checks which host or address it points to. Resolve the host and reject loopback, private and link-local addresses, or allow only known hosts.

result: PASS (0 error, 1 warning, 0 info)
$ echo $?
0
```

A webhook sender that resolves the host and rejects private addresses, then
posts with `requests`, which follows redirects by default. With `--strict` the
warning fails the run:

```text
$ ssrflint --strict testdata/repos/webhooks
ssrflint 0.1.0
path:  testdata/repos/webhooks
files: 1

FAIL  SF002 redirects-followed-after-check (webhooks.py:13)
      This function checks a URL, then fetches it with a client that follows redirects, and nothing here turns redirects off or checks redirect targets. A checked public URL can redirect to an internal address. Disable redirects or validate every hop.

result: FAIL (0 error, 1 warning, 0 info, strict)
$ echo $?
1
```

A clean directory:

```text
$ ssrflint testdata/repos/clean
ssrflint 0.1.0
path:  testdata/repos/clean
files: 1

result: PASS (0 error, 0 warning, 0 info)
$ echo $?
0
```

The fixtures under `testdata/` are made up.

The output above comes from a v0.1.0 build. A build made from a git checkout
without ldflags prints a Go pseudo-version instead, such as
`0.1.0-0.<date>-<commit>`.

## JSON and SARIF

`--format json` prints one object with the number of files read, the findings
and a summary. `--format sarif` prints a SARIF 2.1.0 log with the file, line
and column of every finding, ready for GitHub code scanning.

## In CI

```yaml
- uses: actions/setup-go@<full commit sha> # pin this
  with:
    go-version: stable
- run: go install github.com/ucsurf/ssrflint/cmd/ssrflint@v0.1.0
- run: ssrflint --strict .
```

Pin the actions you use to a commit SHA, including these.

## Limits

- ssrflint matches text patterns. It does not parse the languages, follow data
  flow, or know whether a URL comes from a user. A finding means "look here".
- Checks are matched inside one function. A guard in another function, class or
  module is not seen, so code that is safe can still be reported, and code that
  checks the destination somewhere else is not cleared by that.
- SF002 treats words such as `ipaddress`, `is_private`, `allowlist` or
  `validate_url` as signs of a destination check. A check written with other
  names is missed.
- Redirect handling set on a session or client in another function, or by a
  library default that ssrflint does not know, is not seen.
- Functions are found by indentation or braces. Unusual formatting, generated
  code and minified files can confuse the split.
- Blocklist rules only look at lists whose variable name suggests blocking or
  denying. A blocklist built in code, or loaded from configuration, is not
  checked.
- DNS rebinding, where a checked host resolves to a different address when the
  client connects, is not detected.
- Test files are skipped when a directory is scanned. Pass a test file directly
  to scan it.
- Each file is read up to 4 MiB.

## Development

```sh
make test
make race
make vet
make demo
make secrets   # gitleaks, if installed
```

ssrflint uses only the Go standard library. A test checks that the program does
not link a network package.

## License

MIT. See [LICENSE](LICENSE).

If this tool saved you time, you can support it at [Buy Me a Coffee](https://buymeacoffee.com/ucsurf).
