package cli

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/devpatf/ferret/internal/store"
)

func init() {
	register(func(root *cobra.Command) {
		for _, c := range root.Commands() {
			if c.Name() == "admin" {
				c.AddCommand(adminBackupCmd())
			}
		}
	})
}

// adminBackupCmd writes a consistent online snapshot of the data directory as tar.gz:
// ferret.db and audit.db via SQLite VACUUM INTO (safe while the server runs), seal.key,
// host key and the recordings. Works inside the read-only container (temp files in /tmp).
func adminBackupCmd() *cobra.Command {
	var dataDir, out string
	cmd := &cobra.Command{
		Use:   "backup -o <file.tar.gz|->",
		Short: "Write a consistent snapshot of the data directory (safe while the server runs)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var w io.Writer = cmd.OutOrStdout()
			if out != "-" {
				f, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
				if err != nil {
					return err
				}
				defer f.Close()
				w = f
			}
			if err := writeBackup(cmd.Context(), dataDir, w); err != nil {
				if out != "-" {
					os.Remove(out)
				}
				return err
			}
			if out != "-" {
				fmt.Fprintf(cmd.ErrOrStderr(), "wrote %s\n", out)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", envOr("FERRET_DATA_DIR", "/var/lib/ferret"), "Ferret data directory")
	cmd.Flags().StringVarP(&out, "output", "o", "", "output file (tar.gz) or - for stdout")
	_ = cmd.MarkFlagRequired("output")
	return cmd
}

func writeBackup(ctx context.Context, dataDir string, w io.Writer) error {
	tmp, err := os.MkdirTemp("", "ferret-backup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	for _, db := range []string{"ferret.db", "audit.db"} {
		src := filepath.Join(dataDir, db)
		if _, err := os.Stat(src); err != nil {
			return fmt.Errorf("%s: %w", db, err)
		}
		snap := filepath.Join(tmp, db)
		if err := vacuumInto(ctx, src, snap); err != nil {
			return fmt.Errorf("snapshot %s: %w", db, err)
		}
		if err := addFile(tw, snap, db); err != nil {
			return err
		}
	}
	for _, f := range []string{"seal.key", "host_ed25519_key"} {
		if err := addFile(tw, filepath.Join(dataDir, f), f); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	rec := filepath.Join(dataDir, "recordings")
	err = filepath.WalkDir(rec, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		rel, _ := filepath.Rel(dataDir, p)
		if filepath.Base(p) == "index.db" || filepath.Ext(p) == ".db-wal" || filepath.Ext(p) == ".db-shm" {
			return nil // search index is rebuilt from the recordings
		}
		return addFile(tw, p, rel)
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func vacuumInto(ctx context.Context, src, dst string) error {
	db, err := sql.Open("sqlite", "file:"+src+"?mode=ro&_pragma=busy_timeout(10000)")
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = db.ExecContext(ctx, `VACUUM INTO ?`, dst)
	return err
}

func addFile(tw *tar.Writer, path, name string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: filepath.ToSlash(name), Mode: 0o600, Size: fi.Size(), ModTime: fi.ModTime().UTC().Truncate(time.Second), Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}

var _ = store.Open // the sqlite driver is registered by the store package
