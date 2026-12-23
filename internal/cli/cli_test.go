package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func run(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func repo(name string) string { return filepath.Join("..", "..", "testdata", "repos", name) }

func TestCleanRepoPasses(t *testing.T) {
	code, out, _ := run(repo("clean"))
	if code != 0 || !strings.Contains(out, "result: PASS") {
		t.Errorf("code %d, output:\n%s", code, out)
	}
}

func TestWarningsPassUnlessStrict(t *testing.T) {
	code, out, _ := run(repo("warnings"))
	if code != 0 || !strings.Contains(out, "WARN  SF002") {
		t.Errorf("code %d, output:\n%s", code, out)
	}
	code, out, _ = run("--strict", repo("warnings"))
	if code != 1 || !strings.Contains(out, "FAIL  SF002") || !strings.Contains(out, "strict") {
		t.Errorf("strict: code %d, output:\n%s", code, out)
	}
}

func TestDisable(t *testing.T) {
	code, out, _ := run("--strict", "--disable", "sf002", repo("warnings"))
	if code != 0 || strings.Contains(out, "SF002") {
		t.Errorf("code %d, output:\n%s", code, out)
	}
}

func TestJSON(t *testing.T) {
	_, out, _ := run("--format", "json", repo("warnings"))
	var doc struct {
		Tool     string `json:"tool"`
		Findings []struct {
			Rule string `json:"rule"`
			File string `json:"file"`
			Line int    `json:"line"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		// --json shorthand should give the same output
		t.Fatalf("json: %v\n%s", err, out)
	}
	if doc.Tool != "ssrflint" || len(doc.Findings) != 1 || doc.Findings[0].Rule != "SF002" || doc.Findings[0].File != "hooks.py" || doc.Findings[0].Line != 13 {
		t.Errorf("unexpected json:\n%s", out)
	}
	_, out2, _ := run("--json", repo("warnings"))
	if out2 != out {
		t.Errorf("--json differs from --format json")
	}
}

func TestSARIF(t *testing.T) {
	_, out, _ := run("--format", "sarif", repo("warnings"))
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				}
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex int    `json:"ruleIndex"`
				Locations []struct {
					Physical struct {
						Artifact struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine   int `json:"startLine"`
							StartColumn int `json:"startColumn"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("sarif: %v\n%s", err, out)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 1 {
		t.Fatalf("unexpected sarif:\n%s", out)
	}
	res := doc.Runs[0].Results[0]
	loc := res.Locations[0].Physical
	if res.RuleID != "SF002" || doc.Runs[0].Tool.Driver.Rules[res.RuleIndex].ID != "SF002" {
		t.Errorf("rule id/index mismatch:\n%s", out)
	}
	if loc.Artifact.URI != "hooks.py" || loc.Region.StartLine != 13 || loc.Region.StartColumn < 1 {
		t.Errorf("location %s:%d:%d", loc.Artifact.URI, loc.Region.StartLine, loc.Region.StartColumn)
	}
}

func TestSingleFileAndMultiplePaths(t *testing.T) {
	code, out, _ := run(filepath.Join(repo("warnings"), "hooks.py"))
	if code != 0 || !strings.Contains(out, "(hooks.py:13)") {
		t.Errorf("single file: code %d\n%s", code, out)
	}
	_, out, _ = run(repo("clean"), repo("warnings"))
	if !strings.Contains(out, "files: 2") {
		t.Errorf("multiple paths:\n%s", out)
	}
}

func TestErrors(t *testing.T) {
	cases := [][]string{
		{"--format", "xml"},
		{"--disable", "SF999"},
		{filepath.Join(repo("clean"), "does-not-exist")},
		{filepath.Join("..", "..", "README.md")},
		{"--no-such-flag"},
	}
	for _, c := range cases {
		if code, _, errb := run(c...); code != 2 || errb == "" {
			t.Errorf("%v: code %d, stderr %q", c, code, errb)
		}
	}
}

func TestListRulesAndHelp(t *testing.T) {
	code, out, _ := run("--list-rules")
	if code != 0 || strings.Count(out, "\n") != 5 || !strings.Contains(out, "SF005") {
		t.Errorf("list-rules: code %d\n%s", code, out)
	}
	code, _, errb := run("--help")
	if code != 0 || !strings.Contains(errb, "Usage:") {
		t.Errorf("help: code %d\n%s", code, errb)
	}
	code, out, _ = run("--version")
	if code != 0 || !strings.HasPrefix(out, "ssrflint ") {
		t.Errorf("version: code %d\n%s", code, out)
	}
}

func TestSkipsTestsAndVendorDirs(t *testing.T) {
	dir := t.TempDir()
	src, _ := os.ReadFile(filepath.Join(repo("warnings"), "hooks.py"))
	for _, sub := range []string{"tests", "node_modules", "vendor", "pkg"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, sub, "hooks.py"), src, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "app_test.py"), src, 0o644); err != nil {
		t.Fatal(err)
	}
	_, out, _ := run(dir)
	if !strings.Contains(out, "files: 1") || strings.Count(out, "SF002") != 1 {
		t.Errorf("expected only pkg/hooks.py to be scanned:\n%s", out)
	}
}

func TestIsTestFile(t *testing.T) {
	yes := []string{"a/tests/x.py", "x_test.go", "test_x.py", "x.spec.ts", "x.test.js", "y_spec.rb", "FooTest.php"}
	no := []string{"a/src/x.py", "contest.py", "latest.go", "testdata/rules/x.py", "testing.go"}
	for _, p := range yes {
		if !IsTestFile(p) {
			t.Errorf("%s should be a test file", p)
		}
	}
	for _, p := range no {
		// "testing.go" is a normal source name; only a testing/ directory is skipped
		if p == "testing.go" {
			if IsTestFile(p) {
				t.Errorf("%s should not be a test file", p)
			}
			continue
		}
		if IsTestFile(p) {
			t.Errorf("%s should not be a test file", p)
		}
	}
}
