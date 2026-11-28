package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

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
				// Without an explicit --config a missing default file means "configure from FERRET_*
				// environment variables only" (docker compose with a .env file).
				if !cmd.Flags().Changed("config") && os.Getenv("FERRET_CONFIG") == "" {
					if _, err := os.Stat(cfgPath); errors.Is(err, os.ErrNotExist) {
						cfgPath = ""
					}
				}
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

		// healthcheck for container runtimes without curl/wget (distroless image).
		var url string
		hc := &cobra.Command{
			Use:   "healthcheck",
			Short: "Exit 0 if the local server answers /readyz (for Docker HEALTHCHECK)",
			RunE: func(cmd *cobra.Command, _ []string) error {
				ctx, cancel := context.WithTimeout(cmd.Context(), 4*time.Second)
				defer cancel()
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
				if err != nil {
					return err
				}
				res, err := http.DefaultClient.Do(req)
				if err != nil {
					return err
				}
				res.Body.Close()
				if res.StatusCode != http.StatusOK {
					return fmt.Errorf("%s: %s", url, res.Status)
				}
				return nil
			},
		}
		hc.Flags().StringVar(&url, "url", envDefault("FERRET_HEALTHCHECK_URL", "http://127.0.0.1:8080/readyz"), "readiness URL")
		root.AddCommand(hc)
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
