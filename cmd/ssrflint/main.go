// Command ssrflint looks for weak SSRF protection in source code.
package main

import (
	"os"

	"github.com/ucsurf/ssrflint/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
