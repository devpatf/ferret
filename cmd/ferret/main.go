// Command ferret is the Ferret SSH bastion server and client CLI.
package main

import (
	"os"

	"github.com/devpatf/ferret/internal/cli"
)

func main() {
	os.Exit(cli.Execute())
}
