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
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/policy"
)

func init() {
	register(func(root *cobra.Command) {
		var files []string
		var dryRun, prune bool
		cmd := &cobra.Command{
			Use:   "apply -f <dir|file>",
			Short: "Declaratively apply targets, groups and policies (GitOps; objects get managed_by=file)",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				if len(files) == 0 {
					return errors.New("-f is required")
				}
				d, err := loadDesired(files)
				if err != nil {
					return err
				}
				c, _, err := newAPIClient(true)
				if err != nil {
					return err
				}
				return runApply(cmd.Context(), c, d, prune, dryRun, cmd.OutOrStdout())
			},
		}
		cmd.Flags().StringSliceVarP(&files, "file", "f", nil, "YAML file or directory (repeatable)")
		cmd.Flags().BoolVar(&dryRun, "dry-run", false, "only print the plan")
		cmd.Flags().BoolVar(&prune, "prune", false, "delete file-managed objects that are no longer declared")
		root.AddCommand(cmd)
	})
}

// ---------- declared state ----------

type targetSpec struct {
	Name        string            `yaml:"name" json:"name"`
	Address     string            `yaml:"address" json:"address"`
	Port        int               `yaml:"port" json:"port"`
	Tags        map[string]string `yaml:"tags" json:"tags"`
	Auth        string            `yaml:"auth" json:"auth"`
	HostCA      string            `yaml:"host_ca" json:"host_ca"`
	Description string            `yaml:"description" json:"description"`
	Enabled     bool              `yaml:"enabled" json:"enabled"`
	HostKeyPins []string          `yaml:"host_key_pins" json:"host_key_pins,omitempty"` // nil = keep server's pins
}

type groupSpec struct {
	Name    string   `yaml:"name"`
	Members []string `yaml:"members"` // user names
	Roles   []string `yaml:"roles"`
}

type desiredState struct {
	Targets  []targetSpec
	Groups   []groupSpec
	Policies []*core.Policy
}

type applyDoc struct {
	Kind string    `yaml:"kind"`
	Spec yaml.Node `yaml:"spec"`
}

func loadDesired(paths []string) (*desiredState, error) {
	var files []string
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !fi.IsDir() {
			files = append(files, p)
			continue
		}
		entries, err := os.ReadDir(p)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			ext := strings.ToLower(filepath.Ext(e.Name()))
			if !e.IsDir() && (ext == ".yaml" || ext == ".yml") {
				files = append(files, filepath.Join(p, e.Name()))
			}
		}
	}
	sort.Strings(files)
	d := &desiredState{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		if err := parseDesired(b, d); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
	}
	return d, d.validate()
}

func parseDesired(data []byte, d *desiredState) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for i := 1; ; i++ {
		var doc applyDoc
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if doc.Kind == "" && doc.Spec.Kind == 0 {
			continue // empty document
		}
		switch strings.ToLower(doc.Kind) {
		case "target":
			t := targetSpec{Port: 22, Auth: core.TargetAuthCA, Enabled: true}
			if err := decodeStrict(&doc.Spec, &t); err != nil {
				return fmt.Errorf("document %d (target): %w", i, err)
			}
			d.Targets = append(d.Targets, t)
		case "group":
			var g groupSpec
			if err := decodeStrict(&doc.Spec, &g); err != nil {
				return fmt.Errorf("document %d (group): %w", i, err)
			}
			d.Groups = append(d.Groups, g)
		case "policy":
			p := &core.Policy{Enabled: true}
			if err := decodeStrict(&doc.Spec, p); err != nil {
				return fmt.Errorf("document %d (policy): %w", i, err)
			}
			d.Policies = append(d.Policies, p)
		default:
			return fmt.Errorf("document %d: unknown kind %q (target, group, policy)", i, doc.Kind)
		}
	}
}

func decodeStrict(n *yaml.Node, v any) error {
	b, err := yaml.Marshal(n)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func (d *desiredState) validate() error {
	var errs []string
	seen := map[string]bool{}
	dup := func(kind, name string) {
		k := kind + "/" + strings.ToLower(name)
		if seen[k] {
			errs = append(errs, fmt.Sprintf("duplicate %s %q", kind, name))
		}
		seen[k] = true
	}
	for _, t := range d.Targets {
		if t.Name == "" || t.Address == "" {
			errs = append(errs, "target: name and address are required")
		}
		dup("target", t.Name)
	}
	for _, g := range d.Groups {
		if g.Name == "" {
			errs = append(errs, "group: name is required")
		}
		dup("group", g.Name)
	}
	for _, p := range d.Policies {
		if err := policy.Validate(p); err != nil {
			errs = append(errs, fmt.Sprintf("policy %q: %v", p.Name, err))
		}
		dup("policy", p.Name)
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// ---------- current state ----------

type remoteTarget struct {
	core.Target
	SecretSet bool `json:"secret_set"`
}

type remoteGroup struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Source    string   `json:"source"`
	IdPRef    string   `json:"idp_ref"`
	Members   []string `json:"members"` // user ids
	Roles     []string `json:"roles"`
	ManagedBy string   `json:"managed_by"`
}

type remoteUser struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type currentState struct {
	Targets  []remoteTarget
	Groups   []remoteGroup
	Policies []*core.Policy
	Users    []remoteUser
}

func fetchCurrent(ctx context.Context, c *apiClient) (*currentState, error) {
	var cur currentState
	var err error
	if cur.Targets, err = list[remoteTarget](ctx, c, "/api/v1/targets"); err != nil {
		return nil, fmt.Errorf("targets: %w", err)
	}
	if cur.Groups, err = list[remoteGroup](ctx, c, "/api/v1/groups"); err != nil {
		return nil, fmt.Errorf("groups: %w", err)
	}
	if cur.Policies, err = list[*core.Policy](ctx, c, "/api/v1/policies"); err != nil {
		return nil, fmt.Errorf("policies: %w", err)
	}
	if cur.Users, err = list[remoteUser](ctx, c, "/api/v1/users"); err != nil {
		return nil, fmt.Errorf("users: %w", err)
	}
	return &cur, nil
}

// ---------- plan ----------

// Plan operations.
const (
	opCreate   = "create"
	opUpdate   = "update"
	opDelete   = "delete"
	opConflict = "conflict"
)

type planItem struct {
	Op     string
	Kind   string // target | group | policy
	Name   string
	ID     string
	Fields []string // changed fields (update)
	Note   string   // conflict reason
	Body   any      // request body for create/update
	// groups only
	MemberIDs []string
	Roles     []string
}

type plan struct{ Items []planItem }

func (p *plan) conflicts() int {
	n := 0
	for _, it := range p.Items {
		if it.Op == opConflict {
			n++
		}
	}
	return n
}

func (p *plan) changes() int { return len(p.Items) - p.conflicts() }

// computePlan compares declared and current state. It never touches objects not managed by file.
func computePlan(d *desiredState, cur *currentState, prune bool) (*plan, error) {
	p := &plan{}
	userIDs := map[string]string{}
	for _, u := range cur.Users {
		userIDs[strings.ToLower(u.Name)] = u.ID
	}

	// groups
	curGroups := map[string]remoteGroup{}
	for _, g := range cur.Groups {
		curGroups[strings.ToLower(g.Name)] = g
	}
	declared := map[string]bool{}
	for _, g := range d.Groups {
		declared[strings.ToLower(g.Name)] = true
		var members []string
		for _, m := range g.Members {
			id, ok := userIDs[strings.ToLower(m)]
			if !ok {
				return nil, fmt.Errorf("group %q: unknown user %q", g.Name, m)
			}
			members = append(members, id)
		}
		members = sortedCopy(members)
		roles := sortedCopy(g.Roles)
		existing, ok := curGroups[strings.ToLower(g.Name)]
		if !ok {
			p.Items = append(p.Items, planItem{Op: opCreate, Kind: "group", Name: g.Name, MemberIDs: members, Roles: roles,
				Body: map[string]any{"name": g.Name, "managed_by": core.ManagedByFile}})
			continue
		}
		if existing.ManagedBy != core.ManagedByFile {
			p.Items = append(p.Items, planItem{Op: opConflict, Kind: "group", Name: g.Name, ID: existing.ID, Note: managedNote(existing.ManagedBy, existing.Source)})
			continue
		}
		var fields []string
		if !reflect.DeepEqual(members, sortedCopy(existing.Members)) {
			fields = append(fields, "members")
		}
		if !reflect.DeepEqual(roles, sortedCopy(existing.Roles)) {
			fields = append(fields, "roles")
		}
		if len(fields) > 0 {
			p.Items = append(p.Items, planItem{Op: opUpdate, Kind: "group", Name: g.Name, ID: existing.ID, Fields: fields, MemberIDs: members, Roles: roles})
		}
	}
	if prune {
		for _, g := range cur.Groups {
			if g.ManagedBy == core.ManagedByFile && !declared[strings.ToLower(g.Name)] {
				p.Items = append(p.Items, planItem{Op: opDelete, Kind: "group", Name: g.Name, ID: g.ID})
			}
		}
	}

	// targets
	curTargets := map[string]remoteTarget{}
	for _, t := range cur.Targets {
		curTargets[strings.ToLower(t.Name)] = t
	}
	declared = map[string]bool{}
	for _, t := range d.Targets {
		declared[strings.ToLower(t.Name)] = true
		existing, ok := curTargets[strings.ToLower(t.Name)]
		if !ok {
			body := targetBody(nil, t)
			p.Items = append(p.Items, planItem{Op: opCreate, Kind: "target", Name: t.Name, Body: body})
			continue
		}
		if existing.ManagedBy != core.ManagedByFile {
			p.Items = append(p.Items, planItem{Op: opConflict, Kind: "target", Name: t.Name, ID: existing.ID, Note: managedNote(existing.ManagedBy, "")})
			continue
		}
		if fields := targetDiff(&existing.Target, t); len(fields) > 0 {
			p.Items = append(p.Items, planItem{Op: opUpdate, Kind: "target", Name: t.Name, ID: existing.ID, Fields: fields, Body: targetBody(&existing.Target, t)})
		}
	}
	if prune {
		for _, t := range cur.Targets {
			if t.ManagedBy == core.ManagedByFile && !declared[strings.ToLower(t.Name)] {
				p.Items = append(p.Items, planItem{Op: opDelete, Kind: "target", Name: t.Name, ID: t.ID})
			}
		}
	}

	// policies
	curPols := map[string]*core.Policy{}
	for _, pol := range cur.Policies {
		curPols[pol.Name] = pol
	}
	declared = map[string]bool{}
	for _, pol := range d.Policies {
		declared[pol.Name] = true
		want := normPolicy(pol)
		existing, ok := curPols[pol.Name]
		if !ok {
			p.Items = append(p.Items, planItem{Op: opCreate, Kind: "policy", Name: pol.Name, Body: want})
			continue
		}
		if existing.ManagedBy != core.ManagedByFile {
			p.Items = append(p.Items, planItem{Op: opConflict, Kind: "policy", Name: pol.Name, ID: existing.ID, Note: managedNote(existing.ManagedBy, "")})
			continue
		}
		if fields := jsonFieldDiff(normPolicy(existing), want); len(fields) > 0 {
			want.ID = existing.ID
			p.Items = append(p.Items, planItem{Op: opUpdate, Kind: "policy", Name: pol.Name, ID: existing.ID, Fields: fields, Body: want})
		}
	}
	if prune {
		for _, pol := range cur.Policies {
			if pol.ManagedBy == core.ManagedByFile && !declared[pol.Name] {
				p.Items = append(p.Items, planItem{Op: opDelete, Kind: "policy", Name: pol.Name, ID: pol.ID})
			}
		}
	}
	return p, nil
}

func managedNote(managedBy, source string) string {
	if source == "idp" {
		return "exists as an IdP-synchronised group"
	}
	if managedBy == "" {
		managedBy = core.ManagedByUI
	}
	return "exists and is managed by " + managedBy + " (not touched)"
}

func sortedCopy(s []string) []string {
	out := append([]string{}, s...)
	sort.Strings(out)
	return out
}

// targetBody merges the declared fields onto the existing target (keeps server-side fields such
// as pins learned via TOFU unless the spec sets host_key_pins).
func targetBody(existing *core.Target, t targetSpec) map[string]any {
	pins := t.HostKeyPins
	if pins == nil && existing != nil {
		pins = existing.HostKeyPins
	}
	if pins == nil {
		pins = []string{}
	}
	tags := t.Tags
	if tags == nil {
		tags = map[string]string{}
	}
	body := map[string]any{
		"name": t.Name, "address": t.Address, "port": t.Port, "tags": tags, "auth": t.Auth,
		"host_ca": t.HostCA, "description": t.Description, "enabled": t.Enabled,
		"host_key_pins": pins, "managed_by": core.ManagedByFile,
	}
	if existing != nil {
		body["id"] = existing.ID
	}
	return body
}

func targetDiff(cur *core.Target, t targetSpec) []string {
	var f []string
	if cur.Address != t.Address {
		f = append(f, "address")
	}
	if cur.Port != t.Port {
		f = append(f, "port")
	}
	if !equalTags(cur.Tags, t.Tags) {
		f = append(f, "tags")
	}
	if cur.Auth != t.Auth {
		f = append(f, "auth")
	}
	if cur.HostCA != t.HostCA {
		f = append(f, "host_ca")
	}
	if cur.Description != t.Description {
		f = append(f, "description")
	}
	if cur.Enabled != t.Enabled {
		f = append(f, "enabled")
	}
	if t.HostKeyPins != nil && !reflect.DeepEqual(sortedCopy(cur.HostKeyPins), sortedCopy(t.HostKeyPins)) {
		f = append(f, "host_key_pins")
	}
	return f
}

func equalTags(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

// normPolicy strips server-managed fields so declared and stored policies compare equal.
func normPolicy(p *core.Policy) *core.Policy {
	b, _ := json.Marshal(p)
	var n core.Policy
	_ = json.Unmarshal(b, &n)
	n.ID = ""
	n.CreatedAt, n.UpdatedAt = time.Time{}, time.Time{}
	n.ManagedBy = core.ManagedByFile
	return &n
}

// jsonFieldDiff lists top-level JSON fields that differ.
func jsonFieldDiff(a, b any) []string {
	var ma, mb map[string]any
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	_ = json.Unmarshal(ja, &ma)
	_ = json.Unmarshal(jb, &mb)
	keys := map[string]bool{}
	for k := range ma {
		keys[k] = true
	}
	for k := range mb {
		keys[k] = true
	}
	var out []string
	for k := range keys {
		if k == "created_at" || k == "updated_at" || k == "id" {
			continue
		}
		if !reflect.DeepEqual(ma[k], mb[k]) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func printPlan(w io.Writer, p *plan) {
	if len(p.Items) == 0 {
		fmt.Fprintln(w, "No changes.")
		return
	}
	for _, it := range p.Items {
		switch it.Op {
		case opCreate:
			fmt.Fprintf(w, "+ %s %s\n", it.Kind, it.Name)
		case opUpdate:
			fmt.Fprintf(w, "~ %s %s: %s\n", it.Kind, it.Name, strings.Join(it.Fields, ", "))
		case opDelete:
			fmt.Fprintf(w, "- %s %s\n", it.Kind, it.Name)
		case opConflict:
			fmt.Fprintf(w, "! %s %s: %s\n", it.Kind, it.Name, it.Note)
		}
	}
	fmt.Fprintf(w, "%d change(s), %d conflict(s)\n", p.changes(), p.conflicts())
}

// ---------- apply ----------

func runApply(ctx context.Context, c *apiClient, d *desiredState, prune, dryRun bool, out io.Writer) error {
	cur, err := fetchCurrent(ctx, c)
	if err != nil {
		return err
	}
	p, err := computePlan(d, cur, prune)
	if err != nil {
		return err
	}
	printPlan(out, p)
	if n := p.conflicts(); n > 0 {
		return fmt.Errorf("%d conflict(s): rename the declared objects or remove the UI-managed ones first", n)
	}
	if dryRun || p.changes() == 0 {
		return nil
	}
	return executePlan(ctx, c, p, out)
}

func executePlan(ctx context.Context, c *apiClient, p *plan, out io.Writer) error {
	// create/update in dependency order (groups, targets, policies); delete in reverse order.
	order := map[string]int{"group": 0, "target": 1, "policy": 2}
	items := append([]planItem{}, p.Items...)
	sort.SliceStable(items, func(i, j int) bool {
		di, dj := items[i].Op == opDelete, items[j].Op == opDelete
		if di != dj {
			return !di
		}
		if di {
			return order[items[i].Kind] > order[items[j].Kind]
		}
		return order[items[i].Kind] < order[items[j].Kind]
	})
	base := map[string]string{"group": "/api/v1/groups", "target": "/api/v1/targets", "policy": "/api/v1/policies"}
	for _, it := range items {
		path := base[it.Kind]
		var err error
		switch it.Op {
		case opCreate:
			var created struct {
				ID string `json:"id"`
			}
			err = c.do(ctx, http.MethodPost, path, withManaged(it.Body), &created)
			if err == nil && it.Kind == "group" {
				it.ID = created.ID
				err = syncGroup(ctx, c, it)
			}
		case opUpdate:
			if it.Kind == "group" {
				err = syncGroup(ctx, c, it)
			} else {
				err = c.do(ctx, http.MethodPut, path+"/"+url.PathEscape(it.ID), withManaged(it.Body), nil)
			}
		case opDelete:
			err = c.do(ctx, http.MethodDelete, path+"/"+url.PathEscape(it.ID)+"?managed_by=file", nil, nil)
		}
		var pending *PendingError
		if errors.As(err, &pending) {
			fmt.Fprintf(out, "%s %s %s: %v\n", it.Op, it.Kind, it.Name, err)
			continue
		}
		if err != nil {
			return fmt.Errorf("%s %s %s: %w", it.Op, it.Kind, it.Name, err)
		}
		fmt.Fprintf(out, "%sd %s %s\n", strings.TrimSuffix(it.Op, "e"), it.Kind, it.Name)
	}
	return nil
}

func syncGroup(ctx context.Context, c *apiClient, it planItem) error {
	if it.ID == "" {
		return errors.New("server did not return the group id")
	}
	base := "/api/v1/groups/" + url.PathEscape(it.ID)
	members := it.MemberIDs
	if members == nil {
		members = []string{}
	}
	roles := it.Roles
	if roles == nil {
		roles = []string{}
	}
	// membership and role changes that grant or revoke admin/auditor may become dual-control
	// proposals; the other half is applied regardless and the pending state is reported.
	errM := c.do(ctx, http.MethodPut, base+"/members", map[string]any{"user_ids": members, "managed_by": core.ManagedByFile}, nil)
	var pending *PendingError
	if errM != nil && !errors.As(errM, &pending) {
		return errM
	}
	errR := c.do(ctx, http.MethodPut, base+"/roles", map[string]any{"roles": roles, "managed_by": core.ManagedByFile}, nil)
	if errR != nil {
		return errR
	}
	return errM
}

// withManaged makes sure every write carries managed_by=file.
func withManaged(body any) any {
	switch b := body.(type) {
	case map[string]any:
		b["managed_by"] = core.ManagedByFile
		return b
	case *core.Policy:
		b.ManagedBy = core.ManagedByFile
		// core.Policy marshals managed_by already; return as-is.
		return b
	}
	return body
}
