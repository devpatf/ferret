package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// clientConfig is stored in <config dir>/config.json after `ferret login`.
type clientConfig struct {
	Server         string          `json:"server"`
	Token          string          `json:"token"`
	TokenExpiresAt time.Time       `json:"token_expires_at"`
	SSHHost        string          `json:"ssh_host"`
	JumpSuffix     string          `json:"jump_suffix"`
	User           json.RawMessage `json:"user,omitempty"`
}

// clientDir returns the CLI config directory (FERRET_CONFIG_DIR or <user config dir>/ferret).
func clientDir() (string, error) {
	if d := os.Getenv("FERRET_CONFIG_DIR"); d != "" {
		return d, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "ferret"), nil
}

type clientPaths struct {
	Dir, Config, Key, Cert, KnownHosts string
}

func paths() (clientPaths, error) {
	d, err := clientDir()
	if err != nil {
		return clientPaths{}, err
	}
	return clientPaths{
		Dir:        d,
		Config:     filepath.Join(d, "config.json"),
		Key:        filepath.Join(d, "id_ed25519"),
		Cert:       filepath.Join(d, "id_ed25519-cert.pub"),
		KnownHosts: filepath.Join(d, "known_hosts"),
	}, nil
}

func loadClientConfig() (*clientConfig, error) {
	p, err := paths()
	if err != nil {
		return nil, err
	}
	c := &clientConfig{}
	b, err := os.ReadFile(p.Config)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if err := json.Unmarshal(b, c); err != nil {
			return nil, fmt.Errorf("%s: %w", p.Config, err)
		}
	}
	return c, nil
}

func saveClientConfig(c *clientConfig) error {
	p, err := paths()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(p.Dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(p.Config, b, 0o600)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// apiClient talks to the Ferret HTTP API with a bearer token.
type apiClient struct {
	Server string
	Token  string
	HTTP   *http.Client
}

// APIError is an error response {"error":{"code","message"}}.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("server returned %d %s", e.Status, e.Code)
	}
	return fmt.Sprintf("%s (%s)", e.Message, e.Code)
}

// serverFlag is the global --server override for client commands.
var serverFlag string

// newAPIClient builds a client from flag/env/config. needToken requires a token.
func newAPIClient(needToken bool) (*apiClient, *clientConfig, error) {
	cfg, err := loadClientConfig()
	if err != nil {
		return nil, nil, err
	}
	c := &apiClient{Server: cfg.Server, Token: cfg.Token, HTTP: &http.Client{Timeout: 60 * time.Second}}
	if v := os.Getenv("FERRET_SERVER"); v != "" {
		c.Server = v
	}
	if serverFlag != "" {
		c.Server = serverFlag
	}
	if v := os.Getenv("FERRET_TOKEN"); v != "" {
		c.Token = v
	}
	c.Server = strings.TrimRight(c.Server, "/")
	if c.Server == "" {
		return nil, nil, errors.New("no server configured: run `ferret login <url>` or set FERRET_SERVER")
	}
	if needToken && c.Token == "" {
		return nil, nil, errors.New("not logged in: run `ferret login <url>` or set FERRET_TOKEN")
	}
	if needToken && os.Getenv("FERRET_TOKEN") == "" && !cfg.TokenExpiresAt.IsZero() && time.Now().After(cfg.TokenExpiresAt) {
		return nil, nil, errors.New("your Ferret token expired: run `ferret login " + c.Server + "`")
	}
	return c, cfg, nil
}

// do sends a JSON request (body may be nil) and decodes a JSON response into out (may be nil).
func (c *apiClient) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Server+path, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return parseAPIError(resp.StatusCode, data)
	}
	if resp.StatusCode == http.StatusAccepted {
		var pr struct {
			Proposal *struct {
				ID string `json:"id"`
			} `json:"proposal"`
		}
		if json.Unmarshal(data, &pr) == nil && pr.Proposal != nil {
			return &PendingError{ProposalID: pr.Proposal.ID}
		}
	}
	if out == nil || len(data) == 0 || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if s, ok := out.(*string); ok {
		*s = string(data)
		return nil
	}
	return json.Unmarshal(data, out)
}

// PendingError reports that the server accepted a change as a dual-control proposal; it takes effect
// once a second person approves it.
type PendingError struct{ ProposalID string }

func (e *PendingError) Error() string {
	return "pending four-eyes approval (proposal " + e.ProposalID + ")"
}

func parseAPIError(status int, data []byte) error {
	var e struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	ae := &APIError{Status: status}
	if json.Unmarshal(data, &e) == nil && e.Error.Code != "" {
		ae.Code, ae.Message = e.Error.Code, e.Error.Message
	} else {
		ae.Code = http.StatusText(status)
	}
	if status == http.StatusUnauthorized && ae.Message == "" {
		ae.Message = "not authenticated: run `ferret login`"
	}
	return ae
}

// list fetches all pages of a list endpoint {"items":[…],"next_cursor":"…"} into out (*[]T).
func list[T any](ctx context.Context, c *apiClient, path string) ([]T, error) {
	var all []T
	cursor := ""
	for page := 0; page < 10000; page++ {
		p := path
		if cursor != "" {
			sep := "?"
			if strings.Contains(p, "?") {
				sep = "&"
			}
			p += sep + "cursor=" + url.QueryEscape(cursor)
		}
		var resp struct {
			Items      []T    `json:"items"`
			NextCursor string `json:"next_cursor"`
		}
		if err := c.do(ctx, http.MethodGet, p, nil, &resp); err != nil {
			return nil, err
		}
		all = append(all, resp.Items...)
		if resp.NextCursor == "" || resp.NextCursor == cursor {
			break
		}
		cursor = resp.NextCursor
	}
	return all, nil
}
