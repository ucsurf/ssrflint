// Package cli wires flags, scanning and output together.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"

	"github.com/ucsurf/ssrflint/internal/report"
	"github.com/ucsurf/ssrflint/internal/scan"
)

// Version is set at build time with -ldflags. When it is left at its
// default (ending in -dev), the version recorded by the Go toolchain is
// used instead, so `go install ...@vX.Y.Z` reports X.Y.Z.
var Version = "0.1.0-dev"

func resolveVersion(injected, module string) string {
	if injected != "" && !strings.HasSuffix(injected, "-dev") {
		return injected
	}
	if module != "" && module != "(devel)" {
		return strings.TrimPrefix(module, "v")
	}
	if injected != "" {
		return injected
	}
	return "dev"
}

func currentVersion() string {
	module := ""
	if info, ok := debug.ReadBuildInfo(); ok {
		module = info.Main.Version
	}
	return resolveVersion(Version, module)
}

const usage = `ssrflint looks for weak SSRF protection in source code.

Usage:
  ssrflint [flags] [path ...]

Each path is a file or a directory and defaults to the current directory.
Directories are walked; Python, JavaScript, TypeScript, Go, PHP, Ruby, Java,
Kotlin and C# files are read.

Flags:
`

// maxFile is the largest source file ssrflint reads.
const maxFile = 4 << 20

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true,
	"__pycache__": true, "dist": true, "build": true, "target": true, ".tox": true,
	"bower_components": true, ".next": true, "site-packages": true,
}

// Run executes ssrflint and returns the process exit code:
// 0 clean, 1 findings that fail, 2 tool error.
func Run(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("ssrflint", flag.ContinueOnError)
	fl.SetOutput(stderr)
	fl.Usage = func() {
		fmt.Fprint(stderr, usage)
		fl.PrintDefaults()
	}
	format := fl.String("format", "text", "output format: text, json or sarif")
	asJSON := fl.Bool("json", false, "shorthand for --format json")
	strict := fl.Bool("strict", false, "treat warnings as failures")
	disable := fl.String("disable", "", "comma separated rule ids to skip, for example SF003,SF004")
	list := fl.Bool("list-rules", false, "print the rules and exit")
	showVersion := fl.Bool("version", false, "print the version and exit")

	var pos []string
	rest := args
	for {
		if err := fl.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if fl.NArg() == 0 {
			break
		}
		pos = append(pos, fl.Arg(0))
		rest = fl.Args()[1:]
	}
	if *showVersion {
		fmt.Fprintf(stdout, "ssrflint %s\n", currentVersion())
		return 0
	}
	if *list {
		for _, r := range scan.Rules {
			fmt.Fprintf(stdout, "%s  %-7s %-34s %s\n", r.ID, r.Severity, r.Name, r.Short)
		}
		return 0
	}
	if *asJSON {
		*format = "json"
	}
	switch *format {
	case "text", "json", "sarif":
	default:
		fmt.Fprintf(stderr, "ssrflint: unknown format %q (use text, json or sarif)\n", *format)
		return 2
	}
	off := map[string]bool{}
	for _, id := range strings.Split(*disable, ",") {
		id = strings.ToUpper(strings.TrimSpace(id))
		if id == "" {
			continue
		}
		if _, ok := scan.ByID(id); !ok {
			fmt.Fprintf(stderr, "ssrflint: unknown rule %q\n", id)
			return 2
		}
		off[id] = true
	}
	if len(pos) == 0 {
		pos = []string{"."}
	}

	res := report.Result{Version: currentVersion(), Path: strings.Join(pos, " "), Strict: *strict}
	failed := false
	seen := map[string]bool{}
	for _, p := range pos {
		files, base, err := collect(p)
		if err != nil {
			fmt.Fprintf(stderr, "ssrflint: %v\n", err)
			failed = true
			continue
		}
		for _, f := range files {
			if seen[f] {
				continue
			}
			seen[f] = true
			data, err := readLimited(f)
			if err != nil {
				fmt.Fprintf(stderr, "ssrflint: %v\n", err)
				failed = true
				continue
			}
			rel, rerr := filepath.Rel(base, f)
			if rerr != nil || strings.HasPrefix(rel, "..") {
				rel = f
			}
			rel = filepath.ToSlash(rel)
			res.Files++
			for _, x := range scan.File(rel, data) {
				if !off[x.ID] {
					res.Findings = append(res.Findings, x)
				}
			}
		}
	}
	if failed {
		return 2
	}
	sort.SliceStable(res.Findings, func(a, b int) bool {
		x, y := res.Findings[a], res.Findings[b]
		if x.File != y.File {
			return x.File < y.File
		}
		if x.Line != y.Line {
			return x.Line < y.Line
		}
		return x.ID < y.ID
	})

	res.Finish()
	var werr error
	switch *format {
	case "json":
		werr = report.JSON(stdout, res)
	case "sarif":
		werr = report.SARIF(stdout, res)
	default:
		report.Text(stdout, res)
	}
	if werr != nil {
		fmt.Fprintf(stderr, "ssrflint: writing output: %v\n", werr)
		return 2
	}
	if !res.Pass {
		return 1
	}
	return 0
}

func readLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFile {
		return nil, fmt.Errorf("%s is larger than 4 MiB", path)
	}
	return data, nil
}

// collect lists the source files under p and the directory reported names
// are relative to.
func collect(p string) ([]string, string, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return nil, "", fmt.Errorf("%s is not readable", p)
	}
	if !fi.IsDir() {
		if scan.Lang(p) == "" {
			return nil, "", fmt.Errorf("%s is not a source file ssrflint reads", p)
		}
		return []string{p}, filepath.Dir(p), nil
	}
	var out []string
	err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != p && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil // never follow symlinks
		}
		if !d.Type().IsRegular() || scan.Lang(path) == "" || IsTestFile(path) {
			return nil
		}
		out = append(out, path)
		return nil
	})
	if err != nil {
		return nil, "", fmt.Errorf("cannot read %s: %v", p, err)
	}
	sort.Strings(out)
	return out, p, nil
}

// IsTestFile reports whether a path is a test file, which ssrflint skips when
// walking a directory. A test file named directly on the command line is read.
func IsTestFile(path string) bool {
	p := filepath.ToSlash(path)
	for _, part := range strings.Split(filepath.ToSlash(filepath.Dir(p)), "/") {
		switch strings.ToLower(part) {
		case "test", "tests", "spec", "specs", "__tests__", "e2e", "testing":
			return true
		}
	}
	b := strings.ToLower(filepath.Base(p))
	switch {
	case strings.HasSuffix(b, "_test.go"), strings.HasPrefix(b, "test_"), strings.HasSuffix(b, "_test.py"),
		strings.HasSuffix(b, "_spec.rb"), strings.HasSuffix(b, "_test.rb"),
		strings.HasSuffix(b, "test.php"), strings.HasSuffix(b, "_test.php"),
		strings.HasSuffix(b, "tests.cs"), strings.HasSuffix(b, "test.java"), strings.HasSuffix(b, "tests.java"):
		return true
	}
	for _, ext := range []string{".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts"} {
		if strings.HasSuffix(b, ".test"+ext) || strings.HasSuffix(b, ".spec"+ext) {
			return true
		}
	}
	return false
}
