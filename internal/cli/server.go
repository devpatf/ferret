package cli

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/server"
	"github.com/devpatf/ferret/internal/store"
)

func init() {
	register(func(root *cobra.Command) {
		var cfgPath string
		cmd := &cobra.Command{
			Use:   "server",
			Short: "Run the Ferret server (SSH bastion, web UI and API)",
			RunE: func(cmd *cobra.Command, _ []string) error {
				cfg, err := config.Load(cfgPath)
				if err != nil {
					return err
				}
				ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
				defer stop()
				return server.Run(ctx, cfg)
			},
		}
		cmd.Flags().StringVarP(&cfgPath, "config", "c", envDefault("FERRET_CONFIG", "/etc/ferret/ferret.yaml"), "config file")
		root.AddCommand(cmd)
	})

	// `ferret admin …` commands that modify the local database write to the audit chain. Only one
	// process may append to the chain, so they refuse to run while the server holds the lock.
	AdminAuditHook = func(ctx context.Context, cfg *config.Config, st *store.Store) (audit.Emitter, func() error, error) {
		release, err := server.Lock(cfg, false)
		if err != nil {
			return nil, nil, err
		}
		box, err := server.LoadBox(cfg)
		if err != nil {
			release()
			return nil, nil, err
		}
		log, err := server.OpenAudit(ctx, cfg, st, box, nil, server.NewLogger(cfg))
		if err != nil {
			release()
			return nil, nil, err
		}
		if k, first := log.SealSetup(); first && k != "" {
			// The CLI created the chain (no server ran yet): the key must still be shown once.
			os.Stderr.WriteString("\nAUDIT SEAL VERIFICATION KEY (store offline, shown once):\n  " + k + "\n\n")
		}
		return log, func() error {
			defer release()
			return log.Close()
		}, nil
	}
}

func envDefault(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
