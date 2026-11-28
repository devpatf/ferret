// Package cli implements the ferret command tree. Each area registers its commands from its own
// file via init() → register(...) so parallel work does not collide in one file.
package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/devpatf/ferret/internal/buildinfo"
)

var registrations []func(root *cobra.Command)

// register adds a function that attaches commands to the root command.
func register(f func(root *cobra.Command)) { registrations = append(registrations, f) }

// NewRoot builds the command tree.
func NewRoot() *cobra.Command {
	root := &cobra.Command{
		Use:           "ferret",
		Short:         "Ferret – SSH bastion with SSO and a tamper-evident audit log",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       buildinfo.Version,
	}
	root.SetVersionTemplate(buildinfo.String() + "\n")
	for _, f := range registrations {
		f(root)
	}
	return root
}

// Execute runs the CLI and returns the process exit code.
func Execute() int {
	if err := NewRoot().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "ferret:", err)
		return 1
	}
	return 0
}
