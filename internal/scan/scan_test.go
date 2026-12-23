package scan

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

var wantRe = regexp.MustCompile(`want:\s*((?:SF\d{3}[\s,]*)+)`)
var idRe = regexp.MustCompile(`SF\d{3}`)

func key(line int, id string) string { return id + "@" + strconv.Itoa(line) }

// TestFixtures checks every file under testdata/rules. A line with a
// "want: SF001" comment must produce exactly those findings; every other
// line must produce none.
func TestFixtures(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "testdata", "rules", "*"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no fixtures found: %v", err)
	}
	covered := map[string]bool{}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			want := map[string]bool{}
			for i, line := range strings.Split(string(data), "\n") {
				if m := wantRe.FindStringSubmatch(line); m != nil {
					for _, id := range idRe.FindAllString(m[1], -1) {
						want[key(i+1, id)] = true
						covered[id] = true
					}
				}
			}
			got := map[string]bool{}
			for _, x := range File(filepath.Base(f), data) {
				got[key(x.Line, x.ID)] = true
			}
			var missing, extra []string
			for k := range want {
				if !got[k] {
					missing = append(missing, k)
				}
			}
			for k := range got {
				if !want[k] {
					extra = append(extra, k)
				}
			}
			sort.Strings(missing)
			sort.Strings(extra)
			if len(missing) > 0 || len(extra) > 0 {
				t.Errorf("missing %v, unexpected %v", missing, extra)
			}
		})
	}
	for _, r := range Rules {
		if !covered[r.ID] {
			t.Errorf("rule %s has no fixture with a want comment", r.ID)
		}
	}
}

func TestLang(t *testing.T) {
	cases := map[string]string{
		"a.py": "python", "b.ts": "javascript", "c.go": "go", "d.php": "php",
		"e.rb": "ruby", "f.java": "java", "g.cs": "csharp", "h.md": "", "Makefile": "",
	}
	for in, want := range cases {
		if got := Lang(in); got != want {
			t.Errorf("Lang(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMaskKeepsStringsAndDropsComments(t *testing.T) {
	py := mask([]string{`x = "http://localhost"  # requests.get(url)`}, langPy)
	if !strings.Contains(py[0], "localhost") || strings.Contains(py[0], "requests") {
		t.Errorf("python mask: %q", py[0])
	}
	goline := mask([]string{`u := "http://x" // validateURL(u)`}, langGo)
	if !strings.Contains(goline[0], "http://x") || strings.Contains(goline[0], "validateURL") {
		t.Errorf("go mask: %q", goline[0])
	}
}

func TestUnknownFileTypeIsIgnored(t *testing.T) {
	if fs := File("notes.txt", []byte("urlopen(user_url)")); fs != nil {
		t.Errorf("expected no findings, got %v", fs)
	}
}
