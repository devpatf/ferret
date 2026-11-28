package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/devpatf/ferret/internal/core"
)

const applyYAML = `
kind: target
spec:
  name: db01
  address: 192.0.2.10
  tags: { env: prod, role: database }
---
kind: target
spec:
  name: cobalt
  address: 192.0.2.20
  port: 2200
---
kind: group
spec:
  name: db-team
  members: [alice, bob]
  roles: [user]
---
kind: policy
spec:
  name: db-team-prod
  priority: 10
  effect: allow
  subjects: { groups: [db-team] }
  targets: { tags: { env: prod } }
  logins: [postgres]
  permissions: { shell: true }
`

func desiredFromYAML(t *testing.T, y string) *desiredState {
	t.Helper()
	d := &desiredState{}
	if err := parseDesired([]byte(y), d); err != nil {
		t.Fatal(err)
	}
	if err := d.validate(); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestParseDesiredDefaultsAndErrors(t *testing.T) {
	d := desiredFromYAML(t, applyYAML)
	if len(d.Targets) != 2 || d.Targets[0].Port != 22 || d.Targets[0].Auth != core.TargetAuthCA || !d.Targets[0].Enabled {
		t.Fatalf("target defaults: %+v", d.Targets)
	}
	if len(d.Policies) != 1 || !d.Policies[0].Enabled {
		t.Fatalf("policy defaults: %+v", d.Policies)
	}
	for _, bad := range []string{
		"kind: widget\nspec: {name: x}\n",
		"kind: target\nspec: {name: db01, address: 192.0.2.1, colour: red}\n",
	} {
		if err := parseDesired([]byte(bad), &desiredState{}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	dup := &desiredState{}
	_ = parseDesired([]byte("kind: target\nspec: {name: db01, address: 192.0.2.1}\n---\nkind: target\nspec: {name: DB01, address: 192.0.2.2}\n"), dup)
	if err := dup.validate(); err == nil {
		t.Error("duplicate target accepted")
	}
	inval := &desiredState{}
	_ = parseDesired([]byte("kind: policy\nspec: {name: p, effect: allow}\n"), inval)
	if err := inval.validate(); err == nil {
		t.Error("invalid policy accepted")
	}
}

func TestComputePlanDryRun(t *testing.T) {
	d := desiredFromYAML(t, applyYAML)
	cur := &currentState{
		Users: []remoteUser{{ID: "u_alice", Name: "alice"}, {ID: "u_bob", Name: "bob"}},
		Targets: []remoteTarget{
			{Target: core.Target{ID: "t_db01", Name: "db01", Address: "192.0.2.11", Port: 22, Auth: core.TargetAuthCA, Enabled: true,
				Tags: map[string]string{"env": "prod", "role": "database"}, HostKeyPins: []string{"SHA256:pinned"}, ManagedBy: core.ManagedByFile}},
			{Target: core.Target{ID: "t_cobalt", Name: "cobalt", Address: "192.0.2.20", ManagedBy: core.ManagedByUI}},
			{Target: core.Target{ID: "t_old", Name: "hydra", Address: "192.0.2.30", ManagedBy: core.ManagedByFile}},
			{Target: core.Target{ID: "t_ui", Name: "web01", Address: "192.0.2.40", ManagedBy: core.ManagedByUI}},
		},
		Groups: []remoteGroup{{ID: "g_db", Name: "db-team", Source: "local", Members: []string{"u_alice"}, Roles: []string{"user"}, ManagedBy: core.ManagedByFile}},
	}
	p, err := computePlan(d, cur, true)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	printPlan(&out, p)
	got := out.String()
	for _, want := range []string{
		"~ group db-team: members",
		"~ target db01: address",
		"! target cobalt: exists and is managed by ui",
		"- target hydra",
		"+ policy db-team-prod",
		"4 change(s), 1 conflict(s)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("plan lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "web01") {
		t.Errorf("ui-managed object must not be pruned:\n%s", got)
	}
	// pins learned by TOFU survive an update when the spec does not declare pins
	for _, it := range p.Items {
		if it.Kind == "target" && it.Name == "db01" {
			pins := it.Body.(map[string]any)["host_key_pins"].([]string)
			if len(pins) != 1 || pins[0] != "SHA256:pinned" {
				t.Errorf("pins lost: %v", pins)
			}
		}
	}
	// unknown member
	d.Groups[0].Members = append(d.Groups[0].Members, "mallory")
	if _, err := computePlan(d, cur, false); err == nil {
		t.Error("unknown member accepted")
	}
}

func TestPlanIdempotent(t *testing.T) {
	d := desiredFromYAML(t, applyYAML)
	pol := *d.Policies[0]
	pol.ID, pol.ManagedBy = "p_1", core.ManagedByFile
	cur := &currentState{
		Users: []remoteUser{{ID: "u_alice", Name: "alice"}, {ID: "u_bob", Name: "bob"}},
		Targets: []remoteTarget{
			{Target: core.Target{ID: "t1", Name: "db01", Address: "192.0.2.10", Port: 22, Auth: core.TargetAuthCA, Enabled: true, Tags: map[string]string{"env": "prod", "role": "database"}, ManagedBy: core.ManagedByFile}},
			{Target: core.Target{ID: "t2", Name: "cobalt", Address: "192.0.2.20", Port: 2200, Auth: core.TargetAuthCA, Enabled: true, Tags: map[string]string{}, ManagedBy: core.ManagedByFile}},
		},
		Groups:   []remoteGroup{{ID: "g1", Name: "db-team", Members: []string{"u_bob", "u_alice"}, Roles: []string{"user"}, ManagedBy: core.ManagedByFile}},
		Policies: []*core.Policy{&pol},
	}
	p, err := computePlan(d, cur, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Items) != 0 {
		var out bytes.Buffer
		printPlan(&out, p)
		t.Fatalf("expected no changes:\n%s", out.String())
	}
}

// fakeConfigServer is a tiny in-memory implementation of the config endpoints used by apply.
type fakeConfigServer struct {
	mu       sync.Mutex
	requests []string
	bodies   map[string]map[string]any
}

func (f *fakeConfigServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer fer_apply" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	if r.Method != http.MethodGet {
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		f.bodies[r.Method+" "+r.URL.Path] = b
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/users":
		_, _ = w.Write([]byte(`{"items":[{"id":"u_alice","name":"alice"},{"id":"u_bob","name":"bob"}]}`))
	case r.Method == http.MethodGet:
		_, _ = w.Write([]byte(`{"items":[]}`))
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/groups":
		_, _ = w.Write([]byte(`{"id":"g_new","name":"db-team"}`))
	case r.Method == http.MethodPost:
		_, _ = w.Write([]byte(`{"id":"x_new"}`))
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func TestApplyAgainstServer(t *testing.T) {
	setupClientDirs(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "all.yaml"), []byte(applyYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "README.md"), []byte("ignored"), 0o644)
	fs := &fakeConfigServer{bodies: map[string]map[string]any{}}
	srv := httptest.NewServer(fs)
	defer srv.Close()
	t.Setenv("FERRET_TOKEN", "fer_apply")

	// dry run: only GETs
	root := NewRoot()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetArgs([]string{"--server", srv.URL, "apply", "-f", dir, "--dry-run"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	for _, r := range fs.requests {
		if !strings.HasPrefix(r, "GET ") {
			t.Fatalf("dry-run wrote: %s", r)
		}
	}
	if !strings.Contains(out.String(), "+ target db01") || !strings.Contains(out.String(), "4 change(s)") {
		t.Fatalf("dry-run output:\n%s", out.String())
	}

	fs.requests = nil
	root = NewRoot()
	out.Reset()
	root.SetOut(&out)
	root.SetArgs([]string{"--server", srv.URL, "apply", "-f", dir})
	if err := root.Execute(); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	var writes []string
	for _, r := range fs.requests {
		if !strings.HasPrefix(r, "GET ") {
			writes = append(writes, r)
		}
	}
	want := []string{
		"POST /api/v1/groups", "PUT /api/v1/groups/g_new/members", "PUT /api/v1/groups/g_new/roles",
		"POST /api/v1/targets", "POST /api/v1/targets", "POST /api/v1/policies",
	}
	if strings.Join(writes, "|") != strings.Join(want, "|") {
		t.Fatalf("writes:\n%s", strings.Join(writes, "\n"))
	}
	if fs.bodies["POST /api/v1/policies"]["managed_by"] != core.ManagedByFile || fs.bodies["POST /api/v1/targets"]["managed_by"] != core.ManagedByFile {
		t.Fatalf("managed_by not sent: %v", fs.bodies)
	}
	members := fs.bodies["PUT /api/v1/groups/g_new/members"]["user_ids"].([]any)
	if len(members) != 2 {
		t.Fatalf("members: %v", members)
	}
}

// A 202 answer with a dual-control proposal is reported as pending, not as done.
func TestClientPendingDualControl(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"proposal":{"id":"dc_1","key":"group.roles:g_1"}}`))
	}))
	defer srv.Close()
	c := &apiClient{Server: srv.URL, HTTP: srv.Client()}
	var pending *PendingError
	if err := c.do(context.Background(), http.MethodPut, "/api/v1/groups/g_1/roles", map[string]any{"roles": []string{"admin"}}, nil); !errors.As(err, &pending) || pending.ProposalID != "dc_1" {
		t.Fatalf("expected pending proposal, got %v", err)
	}
}
