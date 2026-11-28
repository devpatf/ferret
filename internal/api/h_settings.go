package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/auth"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/ids"
	"github.com/devpatf/ferret/internal/notify"
	"github.com/devpatf/ferret/internal/store"
)

// Setting keys (contracts §6).
const (
	KeySSOOnly          = "security.sso_only"
	KeyDualControl      = "security.dual_control"
	KeyAdminsRecordings = "security.admins_view_recordings"
	KeyRequireSameIP    = "security.require_same_ip"
	KeyBrowserLogin     = "security.browser_login"
	KeyRetentionRec     = "retention.recordings_days"
	KeyRetentionAudit   = "retention.audit_days"
	KeySinks            = "audit.sinks"
	KeyTSA              = "audit.tsa_url"
	KeyBanner           = "ssh.banner"
)

// ProposalTTL is how long a dual-control proposal stays open.
var ProposalTTL = 7 * 24 * time.Hour

type settingDef struct {
	def any
	// parse validates the raw input against the current value and returns the value to store.
	parse func(s *Server, r *http.Request, raw json.RawMessage, cur any) (any, error)
	// gated reports whether the change needs a second person when dual control is on.
	gated func(before, after any) bool
	// integrity marks integrity-relevant settings (auditors are always notified).
	integrity bool
	// noReauth: changing the key does not need a re-auth (every other key does, whichever endpoint
	// changes it).
	noReauth bool
}

func boolSetting(def bool) settingDef {
	return settingDef{def: def, parse: func(_ *Server, _ *http.Request, raw json.RawMessage, _ any) (any, error) {
		var b bool
		if err := json.Unmarshal(raw, &b); err != nil {
			return nil, badRequest("expected a boolean")
		}
		return b, nil
	}}
}

func daysSetting(def int) settingDef {
	return settingDef{def: def, integrity: true,
		parse: func(_ *Server, _ *http.Request, raw json.RawMessage, _ any) (any, error) {
			var n int
			if err := json.Unmarshal(raw, &n); err != nil || n < 1 || n > 36500 {
				return nil, badRequest("expected a number of days (1..36500)")
			}
			return n, nil
		},
		gated: func(b, a any) bool { return toInt(a) < toInt(b) }}
}

func toInt(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case float64:
		return int(x)
	case json.Number:
		n, _ := x.Int64()
		return int(n)
	}
	return 0
}

func toBool(v any) bool { b, _ := v.(bool); return b }

// webhookIn is the write form of notify.webhooks entries.
type webhookIn struct {
	ID     string   `json:"id"`
	URL    string   `json:"url"`
	Secret *string  `json:"secret"`
	Events []string `json:"events"`
}

type ntfyIn struct {
	URL   string  `json:"url"`
	Topic string  `json:"topic"`
	Token *string `json:"token"`
}

func (s *Server) settingDefs() map[string]settingDef {
	dual := boolSetting(false)
	dual.integrity = true
	dual.gated = func(b, a any) bool { return toBool(b) && !toBool(a) }
	adminsRec := boolSetting(false)
	adminsRec.integrity = true
	adminsRec.gated = func(b, a any) bool { return !toBool(b) && toBool(a) }
	ssoOnly := boolSetting(false)
	ssoOnly.parse = func(s *Server, r *http.Request, raw json.RawMessage, _ any) (any, error) {
		var b bool
		if err := json.Unmarshal(raw, &b); err != nil {
			return nil, badRequest("expected a boolean")
		}
		if b && len(s.cfg.OIDC) == 0 {
			if n, _ := s.st.CountBreakGlass(r.Context()); n == 0 {
				return nil, badRequest("SSO-only mode needs an identity provider or a break-glass account")
			}
		}
		return b, nil
	}
	ssoOnly.gated = func(b, a any) bool { return toBool(b) && !toBool(a) }
	sameIP := boolSetting(false)
	sameIP.gated = func(b, a any) bool { return toBool(b) && !toBool(a) }
	browserLogin := boolSetting(true)
	browserLogin.gated = func(b, a any) bool { return !toBool(b) && toBool(a) }
	return map[string]settingDef{
		KeySSOOnly:          ssoOnly,
		KeyDualControl:      dual,
		KeyAdminsRecordings: adminsRec,
		KeyRequireSameIP:    sameIP,
		KeyBrowserLogin:     browserLogin,
		KeyRetentionRec:     daysSetting(90),
		KeyRetentionAudit:   daysSetting(365),
		KeySinks:            {def: []SinkConfig{}, integrity: true, parse: parseSinks, gated: sinksWeakened},
		KeyTSA: {def: "", parse: func(_ *Server, _ *http.Request, raw json.RawMessage, _ any) (any, error) {
			var v string
			if err := json.Unmarshal(raw, &v); err != nil {
				return nil, badRequest("expected a string")
			}
			if v != "" {
				if u, err := url.Parse(v); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
					return nil, badRequest("tsa_url must be an http(s) URL")
				}
			}
			return v, nil
		}, gated: func(b, a any) bool { bs, _ := b.(string); as, _ := a.(string); return bs != "" && as != bs }},
		notify.KeyWebhooks: {def: []notify.Webhook{}, parse: parseWebhooks, gated: webhooksWeakened},
		notify.KeyNtfy:     {def: nil, parse: parseNtfy, gated: ntfyWeakened},
		KeyBanner: {def: s.cfg.Banner, noReauth: true, parse: func(_ *Server, _ *http.Request, raw json.RawMessage, _ any) (any, error) {
			var v string
			if err := json.Unmarshal(raw, &v); err != nil || len(v) > 4096 {
				return nil, badRequest("expected a string (max 4 KiB)")
			}
			return v, nil
		}},
	}
}

func parseWebhooks(s *Server, _ *http.Request, raw json.RawMessage, cur any) (any, error) {
	var in []webhookIn
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, badRequest("expected a list of webhooks")
	}
	old := map[string]notify.Webhook{}
	if c, ok := cur.([]notify.Webhook); ok {
		for _, h := range c {
			old[h.ID] = h
		}
	}
	out := []notify.Webhook{}
	for _, h := range in {
		if err := notify.ValidateURL(h.URL); err != nil {
			return nil, badRequest("webhook url: %v", err)
		}
		wh := notify.Webhook{ID: h.ID, URL: h.URL, Events: nonNil(h.Events)}
		if wh.ID == "" {
			wh.ID = ids.New("wh")
		}
		switch {
		case h.Secret != nil && *h.Secret != "":
			enc, err := s.o.Box.Seal(notify.WebhookPurpose(wh.ID), []byte(*h.Secret))
			if err != nil {
				return nil, err
			}
			wh.SecretEnc = enc
		case h.Secret == nil:
			wh.SecretEnc = old[wh.ID].SecretEnc
		}
		out = append(out, wh)
	}
	return out, nil
}

func parseNtfy(s *Server, _ *http.Request, raw json.RawMessage, cur any) (any, error) {
	if string(bytes.TrimSpace(raw)) == "null" {
		return nil, nil
	}
	var in ntfyIn
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, badRequest("expected {url, topic, token?}")
	}
	if err := notify.ValidateURL(in.URL); err != nil || in.Topic == "" || strings.ContainsAny(in.Topic, "/?# ") {
		return nil, badRequest("ntfy needs a valid url and topic")
	}
	out := &notify.Ntfy{URL: in.URL, Topic: in.Topic}
	switch {
	case in.Token != nil && *in.Token != "":
		enc, err := s.o.Box.Seal(notify.NtfyPurpose, []byte(*in.Token))
		if err != nil {
			return nil, err
		}
		out.TokenEnc = enc
	case in.Token == nil:
		if c, ok := cur.(*notify.Ntfy); ok && c != nil {
			out.TokenEnc = c.TokenEnc
		}
	}
	return out, nil
}

func parseSinks(_ *Server, _ *http.Request, raw json.RawMessage, cur any) (any, error) {
	var in []SinkConfig
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, badRequest("expected a list of sink configurations")
	}
	old := map[string]SinkConfig{}
	for _, sc := range cur.([]SinkConfig) {
		old[sc.ID] = sc
	}
	seen := map[string]bool{}
	for i := range in {
		sc := &in[i]
		switch sc.Kind {
		case "syslog", "webhook", "file", "s3":
		default:
			return nil, badRequest("sink kind must be syslog, webhook, file or s3")
		}
		if sc.ID == "" {
			sc.ID = ids.New("sink")
		}
		if seen[sc.ID] {
			return nil, badRequest("duplicate sink id %s", sc.ID)
		}
		seen[sc.ID] = true
		if sc.Options == nil {
			sc.Options = map[string]any{}
		}
		// values the client echoed back redacted keep their stored (encrypted) value
		for k, v := range sc.Options {
			if str, ok := v.(string); ok && strings.HasPrefix(str, "<redacted") {
				if prev, ok := old[sc.ID].Options[k]; ok {
					sc.Options[k] = prev
				} else {
					delete(sc.Options, k)
				}
			}
		}
	}
	return in, nil
}

// sinksWeakened: a sink removed, disabled or no longer required, or the kind or options
// (destination, credentials, …) of an enabled sink changed.
func sinksWeakened(b, a any) bool {
	after := map[string]SinkConfig{}
	for _, sc := range a.([]SinkConfig) {
		after[sc.ID] = sc
	}
	for _, sc := range b.([]SinkConfig) {
		n, ok := after[sc.ID]
		if !ok || (sc.Enabled && !n.Enabled) || (sc.Required && !n.Required) {
			return true
		}
		if (sc.Enabled || sc.Required) && (sc.Kind != n.Kind || !reflect.DeepEqual(toJSONValue(nonNilMap(sc.Options)), toJSONValue(nonNilMap(n.Options)))) {
			return true
		}
	}
	return false
}

func nonNilMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

// webhooksWeakened: an existing webhook removed or redirected to another URL.
func webhooksWeakened(b, a any) bool {
	after := map[string]notify.Webhook{}
	for _, h := range a.([]notify.Webhook) {
		after[h.ID] = h
	}
	for _, h := range b.([]notify.Webhook) {
		if n, ok := after[h.ID]; !ok || n.URL != h.URL {
			return true
		}
	}
	return false
}

// ntfyWeakened: ntfy removed or redirected (URL or topic).
func ntfyWeakened(b, a any) bool {
	bn, _ := b.(*notify.Ntfy)
	an, _ := a.(*notify.Ntfy)
	if bn == nil || bn.URL == "" {
		return false
	}
	return an == nil || an.URL != bn.URL || an.Topic != bn.Topic
}

// current reads the stored value of key (typed) or its default.
func (s *Server) current(r *http.Request, key string, d settingDef) any {
	ctx := r.Context()
	switch key {
	case KeySinks:
		var v []SinkConfig
		if err := s.st.GetSetting(ctx, key, &v); err != nil || v == nil {
			return []SinkConfig{}
		}
		return v
	case notify.KeyWebhooks:
		var v []notify.Webhook
		if err := s.st.GetSetting(ctx, key, &v); err != nil || v == nil {
			return []notify.Webhook{}
		}
		return v
	case notify.KeyNtfy:
		var v *notify.Ntfy
		if err := s.st.GetSetting(ctx, key, &v); err != nil {
			return (*notify.Ntfy)(nil)
		}
		return v
	}
	var raw json.RawMessage
	if err := s.st.GetSetting(ctx, key, &raw); err != nil {
		return d.def
	}
	switch d.def.(type) {
	case bool:
		var b bool
		if json.Unmarshal(raw, &b) == nil {
			return b
		}
	case int:
		var n int
		if json.Unmarshal(raw, &n) == nil {
			return n
		}
	case string:
		var v string
		if json.Unmarshal(raw, &v) == nil {
			return v
		}
	}
	return d.def
}

// display renders a value for GET /settings (secrets hidden).
func display(key string, v any) any {
	switch key {
	case notify.KeyWebhooks:
		out := []map[string]any{}
		for _, h := range v.([]notify.Webhook) {
			out = append(out, map[string]any{"id": h.ID, "url": h.URL, "events": nonNil(h.Events), "secret_set": len(h.SecretEnc) > 0})
		}
		return out
	case notify.KeyNtfy:
		n, _ := v.(*notify.Ntfy)
		if n == nil {
			return nil
		}
		return map[string]any{"url": n.URL, "topic": n.Topic, "token_set": len(n.TokenEnc) > 0}
	}
	return Redact(toJSONValue(v))
}

func (s *Server) settingsMap(r *http.Request) map[string]any {
	out := map[string]any{}
	for k, d := range s.settingDefs() {
		out[k] = display(k, s.current(r, k, d))
	}
	return out
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.settingsMap(r))
}

func (s *Server) patchSettings(w http.ResponseWriter, r *http.Request) {
	var body map[string]json.RawMessage
	if err := decode(r, &body); err != nil {
		s.fail(w, r, err)
		return
	}
	reason := ""
	if raw, ok := body["_reason"]; ok {
		_ = json.Unmarshal(raw, &reason)
		delete(body, "_reason")
	}
	proposals, err := s.changeSettings(r, body, reason)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(proposals) > 0 {
		writeJSON(w, http.StatusAccepted, map[string]any{"proposal": proposals[0], "proposals": proposals})
		return
	}
	writeJSON(w, http.StatusOK, s.settingsMap(r))
}

// changeSettings validates all keys first, then applies ungated changes and files proposals for
// gated ones.
func (s *Server) changeSettings(r *http.Request, body map[string]json.RawMessage, reason string) ([]*store.Proposal, error) {
	defs := s.settingDefs()
	keys := make([]string, 0, len(body))
	for k := range body {
		if _, ok := defs[k]; !ok {
			return nil, badRequest("unknown setting %q", k)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	type change struct {
		key           string
		before, after any
		def           settingDef
	}
	var changes []change
	for _, k := range keys {
		d := defs[k]
		cur := s.current(r, k, d)
		v, err := d.parse(s, r, body[k], cur)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k, err)
		}
		if reflect.DeepEqual(toJSONValue(cur), toJSONValue(v)) {
			continue
		}
		changes = append(changes, change{k, cur, v, d})
	}
	// re-auth is a property of the key, not of the endpoint (PATCH /settings and PUT /audit/sinks
	// apply the same rules); it is checked for all keys before anything is applied
	for _, c := range changes {
		if c.def.noReauth {
			continue
		}
		if p := pr(r); p.sess == nil || !s.o.Auth.FreshAuth(p.sess, config.ReauthWindow) {
			return nil, fmt.Errorf("%w: changing %s requires a re-authentication", auth.ErrReauthRequired, c.key)
		}
	}
	dualOn := toBool(s.current(r, KeyDualControl, defs[KeyDualControl]))
	var proposals []*store.Proposal
	for _, c := range changes {
		if dualOn && c.def.gated != nil && c.def.gated(c.before, c.after) {
			p, err := s.propose(r, c.key, c.before, c.after, reason)
			if err != nil {
				return nil, err
			}
			proposals = append(proposals, p)
			continue
		}
		if err := s.applySetting(r, c.key, c.before, c.after, c.def, nil); err != nil {
			return nil, err
		}
	}
	return proposals, nil
}

// applySetting emits config.changed and stores the value. approvedBy is set for dual-control.
func (s *Server) applySetting(r *http.Request, key string, before, after any, d settingDef, p *store.Proposal) error {
	weakening := d.gated != nil && d.gated(before, after)
	sev := audit.SevNotice
	if d.integrity || weakening {
		sev = audit.SevHigh
	}
	data := map[string]any{"key": key, "diff": map[string]any{"before": Redact(toJSONValue(before)), "after": Redact(toJSONValue(after))}, "weakening": weakening}
	if p != nil {
		data["proposal_id"], data["proposed_by"] = p.ID, p.ProposerName
	}
	if err := s.emit(r, audit.Event{Type: audit.TConfigChanged, Severity: sev, Subject: &audit.Subject{Kind: "setting", Name: key}, Data: data}); err != nil {
		return err
	}
	var err error
	if key == KeySinks {
		err = s.o.Audit.ConfigureSinks(r.Context(), after.([]SinkConfig))
	} else {
		err = s.st.SetSetting(r.Context(), key, after)
	}
	if err != nil {
		return err
	}
	if d.integrity || weakening {
		by := pr(r).id.UserName
		if p != nil {
			by = p.ProposerName + " (approved by " + by + ")"
		}
		title := "Integrity-relevant setting changed: " + key
		if weakening {
			title = "Security setting weakened: " + key
		}
		s.notifyAuditors(r, audit.TConfigChanged, title, fmt.Sprintf("%s changed %s.", by, key))
	}
	return nil
}

func (s *Server) propose(r *http.Request, key string, before, after any, reason string) (*store.Proposal, error) {
	return s.proposeValue(r, key, map[string]any{"before": Redact(toJSONValue(before)), "after": Redact(toJSONValue(after))}, after, reason, key)
}

// proposeValue files a dual-control proposal. display is the redacted change shown to approvers,
// value is stored encrypted and applied on approval; label names the change in notifications.
func (s *Server) proposeValue(r *http.Request, key string, display map[string]any, value any, reason, label string) (*store.Proposal, error) {
	id := pr(r).id
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	p := &store.Proposal{ID: ids.New("dc"), Key: key, Reason: truncate(reason, 500), ProposerID: id.UserID, ProposerName: id.UserName,
		Status: store.ProposalPending, CreatedAt: s.now().UTC(), ExpiresAt: s.now().UTC().Add(ProposalTTL)}
	p.ValueEnc, err = s.o.Box.Seal("dualcontrol:"+p.ID, raw)
	if err != nil {
		return nil, err
	}
	p.Display, _ = json.Marshal(display)
	if err := s.emit(r, audit.Event{Type: audit.TDualControl, Severity: audit.SevHigh, Outcome: audit.OutcomePending, Subject: proposalSubject(key),
		Data: map[string]any{"action": "proposed", "proposal_id": p.ID, "change": json.RawMessage(p.Display), "reason": p.Reason}}); err != nil {
		return nil, err
	}
	if err := s.st.CreateProposal(r.Context(), p); err != nil {
		return nil, err
	}
	if s.o.Notifier != nil {
		s.o.Notifier.Notify(r.Context(), notify.Message{Event: audit.TDualControl, Severity: audit.SevHigh, To: []string{notify.ToAuditors, notify.ToAdmins},
			Title: "Four-eyes approval needed: " + label, URL: strings.TrimRight(s.cfg.PublicURL, "/") + "/settings",
			Body: fmt.Sprintf("%s proposed to change %s. A second admin or auditor has to approve it.", id.UserName, label)})
	}
	return p, nil
}

func proposalSubject(key string) *audit.Subject {
	if kind, id, ok := strings.Cut(key, ":"); ok && isPrivilegedProposal(key) {
		k, _, _ := strings.Cut(kind, ".")
		return &audit.Subject{Kind: k, ID: id, Name: key}
	}
	return &audit.Subject{Kind: "setting", Name: key}
}

func (s *Server) listProposals(w http.ResponseWriter, r *http.Request) {
	ps, err := s.st.ListProposals(r.Context(), r.URL.Query().Get("status"), 500)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, paginate(r, ps))
}

func (s *Server) decideProposal(w http.ResponseWriter, r *http.Request, approve bool) {
	var req struct {
		Comment string `json:"comment"`
	}
	if err := decodeOptional(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	p, err := s.st.GetProposal(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	id := pr(r).id
	if p.ProposerID == id.UserID {
		s.fail(w, r, fmt.Errorf("%w: a second person must decide this proposal", auth.ErrForbidden))
		return
	}
	if approve {
		if err := s.mayApprove(r, p); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if p.Status != store.ProposalPending {
		s.fail(w, r, fmt.Errorf("%w: proposal is %s", auth.ErrConflict, p.Status))
		return
	}
	if !s.now().Before(p.ExpiresAt) {
		s.fail(w, r, fmt.Errorf("%w: proposal expired", auth.ErrConflict))
		return
	}
	now := s.now().UTC()
	p.DecidedBy, p.DecidedByName, p.DecidedAt, p.Comment = id.UserID, id.UserName, &now, truncate(req.Comment, 500)
	action, outcome := "rejected", audit.OutcomeDenied
	p.Status = store.ProposalRejected
	if approve {
		action, outcome, p.Status = "approved", audit.OutcomeSuccess, store.ProposalApproved
	}
	if err := s.emit(r, audit.Event{Type: audit.TDualControl, Severity: audit.SevHigh, Outcome: outcome, Subject: proposalSubject(p.Key),
		Data: map[string]any{"action": action, "proposal_id": p.ID, "proposed_by": p.ProposerName, "comment": p.Comment}}); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.st.DecideProposal(r.Context(), p); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.fail(w, r, fmt.Errorf("%w: proposal was decided concurrently", auth.ErrConflict))
			return
		}
		s.fail(w, r, err)
		return
	}
	if approve {
		if err := s.applyProposal(r, p); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) applyProposal(r *http.Request, p *store.Proposal) error {
	if isPrivilegedProposal(p.Key) {
		v, err := s.openPrivValue(p)
		if err != nil {
			return err
		}
		return s.applyPrivilegedProposal(r, p, v)
	}
	raw, err := s.o.Box.Open("dualcontrol:"+p.ID, p.ValueEnc)
	if err != nil {
		return err
	}
	defs := s.settingDefs()
	d, ok := defs[p.Key]
	if !ok {
		return badRequest("unknown setting %q", p.Key)
	}
	before := s.current(r, p.Key, d)
	var after any
	switch p.Key {
	case KeySinks:
		var v []SinkConfig
		err = json.Unmarshal(raw, &v)
		after = v
	default:
		after, err = d.parse(s, r, raw, before)
	}
	if err != nil {
		return err
	}
	return s.applySetting(r, p.Key, before, after, d, p)
}

func (s *Server) approveProposal(w http.ResponseWriter, r *http.Request) {
	s.decideProposal(w, r, true)
}
func (s *Server) rejectProposal(w http.ResponseWriter, r *http.Request) {
	s.decideProposal(w, r, false)
}

// expireProposals closes proposals that were not decided in time (background job).
func (s *Server) expireProposals(ctx context.Context) {
	ids, err := s.st.ExpireProposals(ctx, s.now())
	if err != nil {
		s.log.Warn("expire dual-control proposals", "err", err)
		return
	}
	for _, id := range ids {
		_, _ = s.o.Audit.Emit(ctx, audit.Event{Type: audit.TDualControl, Severity: audit.SevNotice, Actor: audit.Actor{Kind: audit.ActorSystem, Name: "dualcontrol"},
			Outcome: audit.OutcomeFailure, Subject: &audit.Subject{Kind: "setting"}, Data: map[string]any{"action": "expired", "proposal_id": id}})
	}
}

// ---------- audit sinks ----------

func (s *Server) getSinks(w http.ResponseWriter, r *http.Request) {
	cur := s.current(r, KeySinks, settingDef{}).([]SinkConfig)
	out := []any{}
	for _, sc := range cur {
		out = append(out, Redact(toJSONValue(sc)))
	}
	writeJSON(w, http.StatusOK, paginate(r, out))
}

func (s *Server) putSinks(w http.ResponseWriter, r *http.Request) {
	var raw json.RawMessage
	if err := decode(r, &raw); err != nil {
		s.fail(w, r, err)
		return
	}
	proposals, err := s.changeSettings(r, map[string]json.RawMessage{KeySinks: raw}, r.URL.Query().Get("reason"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(proposals) > 0 {
		writeJSON(w, http.StatusAccepted, map[string]any{"proposal": proposals[0], "proposals": proposals})
		return
	}
	s.getSinks(w, r)
}

var _ = slices.Contains[[]string]
