package cli

import (
	"os/exec"
	"strings"
	"testing"
)

// ssrflint never opens a network connection, and SECURITY.md says so. This
// test fails if the program starts to link a package that could.
func TestNoNetworkPackagesLinked(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", "github.com/ucsurf/ssrflint/cmd/ssrflint")
	cmd.Dir = "."
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("go list unavailable: %v", err)
	}
	for _, pkg := range strings.Fields(string(out)) {
		switch pkg {
		case "net", "net/http", "net/url", "crypto/tls", "net/rpc", "net/smtp":
			t.Errorf("ssrflint links %s", pkg)
		}
	}
}
