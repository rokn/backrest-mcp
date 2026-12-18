package main

import (
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"

	v1 "github.com/garethgeorge/backrest/gen/go/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const redacted = "[REDACTED]"

// ---------------------------------------------------------------------------
// Layer 1: allow-list views of the backrest config.
//
// Backrest's GetConfig returns repo passwords, restic env vars (cloud keys),
// notification tokens, bcrypt hashes and the instance's private key in
// plaintext. Instead of stripping known-secret fields (which silently breaks
// when backrest adds a new one), we copy only fields known to be safe into our
// own structs. Anything not listed here never reaches the model.
// ---------------------------------------------------------------------------

type configView struct {
	Instance  string         `json:"instance"`
	Repos     []repoView     `json:"repos"`
	Plans     []planView     `json:"plans"`
	Auth      authView       `json:"auth"`
	Multihost *multihostView `json:"multihost,omitempty"`
}

type authView struct {
	Disabled bool     `json:"disabled"`
	Users    []string `json:"users"`
}

type multihostView struct {
	KnownHosts        []peerView `json:"knownHosts,omitempty"`
	AuthorizedClients []peerView `json:"authorizedClients,omitempty"`
}

type peerView struct {
	InstanceID  string   `json:"instanceId"`
	InstanceURL string   `json:"instanceUrl,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
}

type repoView struct {
	ID             string          `json:"id"`
	GUID           string          `json:"guid,omitempty"`
	URI            string          `json:"uri"`
	Engine         string          `json:"engine,omitempty"`
	HasPassword    bool            `json:"hasPassword"`
	EnvVarNames    []string        `json:"envVarNames,omitempty"`
	Flags          []string        `json:"flags,omitempty"`
	PrunePolicy    json.RawMessage `json:"prunePolicy,omitempty"`
	CheckPolicy    json.RawMessage `json:"checkPolicy,omitempty"`
	ForgetPolicy   json.RawMessage `json:"forgetPolicy,omitempty"`
	CommandPrefix  json.RawMessage `json:"commandPrefix,omitempty"`
	AutoUnlock     bool            `json:"autoUnlock,omitempty"`
	AutoInitialize bool            `json:"autoInitialize,omitempty"`
	Shared         bool            `json:"shared,omitempty"`
	Hooks          []hookView      `json:"hooks,omitempty"`
}

type planView struct {
	ID               string          `json:"id"`
	Repo             string          `json:"repo"`
	Paths            []string        `json:"paths"`
	Excludes         []string        `json:"excludes,omitempty"`
	IExcludes        []string        `json:"iexcludes,omitempty"`
	Schedule         json.RawMessage `json:"schedule,omitempty"`
	Retention        json.RawMessage `json:"retention,omitempty"`
	BackupFlags      []string        `json:"backupFlags,omitempty"`
	SkipIfUnchanged  bool            `json:"skipIfUnchanged,omitempty"`
	DockerContainers []string        `json:"dockerContainers,omitempty"`
	Hooks            []hookView      `json:"hooks,omitempty"`
}

type hookView struct {
	Conditions []string          `json:"conditions"`
	OnError    string            `json:"onError,omitempty"`
	Action     string            `json:"action"`
	Details    map[string]string `json:"details,omitempty"`
}

type viewOpts struct {
	showHookCommands bool
}

func protoJSON(m proto.Message) json.RawMessage {
	if m == nil || !m.ProtoReflect().IsValid() {
		return nil
	}
	b, err := protojson.MarshalOptions{UseEnumNumbers: false}.Marshal(m)
	if err != nil || string(b) == "{}" {
		return nil
	}
	return b
}

func newConfigView(c *v1.Config, o viewOpts) configView {
	v := configView{Instance: c.GetInstance()}
	for _, r := range c.GetRepos() {
		v.Repos = append(v.Repos, newRepoView(r, o))
	}
	for _, p := range c.GetPlans() {
		v.Plans = append(v.Plans, newPlanView(p, o))
	}
	v.Auth.Disabled = c.GetAuth().GetDisabled()
	for _, u := range c.GetAuth().GetUsers() {
		v.Auth.Users = append(v.Auth.Users, u.GetName())
	}
	if mh := c.GetMultihost(); mh != nil && (len(mh.GetKnownHosts()) > 0 || len(mh.GetAuthorizedClients()) > 0) {
		mv := &multihostView{}
		for _, p := range mh.GetKnownHosts() {
			mv.KnownHosts = append(mv.KnownHosts, newPeerView(p))
		}
		for _, p := range mh.GetAuthorizedClients() {
			mv.AuthorizedClients = append(mv.AuthorizedClients, newPeerView(p))
		}
		v.Multihost = mv
	}
	return v
}

func newPeerView(p *v1.Multihost_Peer) peerView {
	pv := peerView{InstanceID: p.GetInstanceId(), InstanceURL: sanitizeURL(p.GetInstanceUrl())}
	for _, perm := range p.GetPermissions() {
		s := perm.GetType().String()
		if len(perm.GetScopes()) > 0 {
			s += " [" + strings.Join(perm.GetScopes(), ", ") + "]"
		}
		pv.Permissions = append(pv.Permissions, s)
	}
	return pv
}

func newRepoView(r *v1.Repo, o viewOpts) repoView {
	v := repoView{
		ID:             r.GetId(),
		GUID:           r.GetGuid(),
		URI:            sanitizeRepoURI(r.GetUri()),
		HasPassword:    r.GetPassword() != "",
		PrunePolicy:    protoJSON(r.GetPrunePolicy()),
		CheckPolicy:    protoJSON(r.GetCheckPolicy()),
		ForgetPolicy:   protoJSON(r.GetForgetPolicy()),
		CommandPrefix:  protoJSON(r.GetCommandPrefix()),
		AutoUnlock:     r.GetAutoUnlock(),
		AutoInitialize: r.GetAutoInitialize(),
		Shared:         r.GetShared(),
	}
	if r.GetEngine() != v1.Repo_ENGINE_UNSPECIFIED {
		v.Engine = r.GetEngine().String()
	}
	for _, e := range r.GetEnv() {
		name, _, _ := strings.Cut(e, "=")
		v.EnvVarNames = append(v.EnvVarNames, name)
	}
	for _, f := range r.GetFlags() {
		v.Flags = append(v.Flags, redactFlagValue(f))
	}
	for _, h := range r.GetHooks() {
		v.Hooks = append(v.Hooks, newHookView(h, o))
	}
	return v
}

func newPlanView(p *v1.Plan, o viewOpts) planView {
	v := planView{
		ID:              p.GetId(),
		Repo:            p.GetRepo(),
		Paths:           p.GetPaths(),
		Excludes:        p.GetExcludes(),
		IExcludes:       p.GetIexcludes(),
		Schedule:        protoJSON(p.GetSchedule()),
		Retention:       protoJSON(p.GetRetention()),
		SkipIfUnchanged: p.GetSkipIfUnchanged(),
	}
	for _, f := range p.GetBackupFlags() {
		v.BackupFlags = append(v.BackupFlags, redactFlagValue(f))
	}
	for _, c := range p.GetDocker().GetContainers() {
		v.DockerContainers = append(v.DockerContainers, c.GetContainerName())
	}
	for _, h := range p.GetHooks() {
		v.Hooks = append(v.Hooks, newHookView(h, o))
	}
	return v
}

func newHookView(h *v1.Hook, o viewOpts) hookView {
	v := hookView{Details: map[string]string{}}
	for _, c := range h.GetConditions() {
		v.Conditions = append(v.Conditions, c.String())
	}
	if h.GetOnError() != v1.Hook_ON_ERROR_IGNORE {
		v.OnError = h.GetOnError().String()
	}
	switch a := h.GetAction().(type) {
	case *v1.Hook_ActionCommand:
		v.Action = "command"
		if o.showHookCommands {
			v.Details["command"] = a.ActionCommand.GetCommand()
		} else {
			v.Details["command"] = redacted + " (set BACKREST_MCP_SHOW_HOOK_COMMANDS=true to show)"
		}
	case *v1.Hook_ActionWebhook:
		v.Action = "webhook"
		v.Details["method"] = a.ActionWebhook.GetMethod().String()
		v.Details["url"] = urlOrigin(a.ActionWebhook.GetWebhookUrl())
	case *v1.Hook_ActionDiscord:
		v.Action = "discord"
		v.Details["url"] = urlOrigin(a.ActionDiscord.GetWebhookUrl())
	case *v1.Hook_ActionSlack:
		v.Action = "slack"
		v.Details["url"] = urlOrigin(a.ActionSlack.GetWebhookUrl())
	case *v1.Hook_ActionHealthchecks:
		v.Action = "healthchecks"
		v.Details["url"] = urlOrigin(a.ActionHealthchecks.GetWebhookUrl())
	case *v1.Hook_ActionShoutrrr:
		v.Action = "shoutrrr"
		v.Details["service"] = urlScheme(a.ActionShoutrrr.GetShoutrrrUrl())
	case *v1.Hook_ActionGotify:
		v.Action = "gotify"
		v.Details["baseUrl"] = urlOrigin(a.ActionGotify.GetBaseUrl())
	case *v1.Hook_ActionTelegram:
		v.Action = "telegram"
		v.Details["chatId"] = a.ActionTelegram.GetChatId()
	case *v1.Hook_ActionDocker:
		v.Action = "docker"
		v.Details["action"] = a.ActionDocker.GetAction().String()
		if cs := a.ActionDocker.GetContainers(); len(cs) > 0 {
			v.Details["containers"] = strings.Join(cs, ", ")
		}
	default:
		v.Action = "unknown"
	}
	if len(v.Details) == 0 {
		v.Details = nil
	}
	return v
}

var envRefRe = regexp.MustCompile(`^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$`)

// isEnvRef reports whether s is just a reference to an environment variable
// (backrest expands ${VAR} in secret fields). Those are not secrets themselves
// and are useful to show.
func isEnvRef(s string) bool { return envRefRe.MatchString(s) }

// redactFlagValue keeps the flag name but hides its value:
// "--option=s3.secret=abc" -> "--option=[REDACTED]", "-o x=y" -> "-o [REDACTED]".
func redactFlagValue(f string) string {
	f = strings.TrimSpace(f)
	if i := strings.IndexAny(f, "= "); i > 0 && strings.HasPrefix(f, "-") {
		val := strings.TrimSpace(f[i+1:])
		if isEnvRef(val) {
			return f
		}
		return f[:i+1] + redacted
	}
	return f
}

var userinfoPassRe = regexp.MustCompile(`(://[^/@:\s]*):[^/@\s]*@`)

// sanitizeRepoURI hides any password embedded in a restic repository string
// such as "rest:https://user:pass@host/" while keeping the rest readable.
func sanitizeRepoURI(uri string) string {
	return userinfoPassRe.ReplaceAllString(uri, "${1}:"+redacted+"@")
}

// sanitizeURL removes userinfo from a URL.
func sanitizeURL(raw string) string {
	if raw == "" || isEnvRef(raw) {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return redacted
	}
	u.User = nil
	return u.String()
}

// urlOrigin returns only scheme://host: webhook paths and queries routinely
// carry the token (Discord, Slack, healthchecks UUIDs, ntfy topics...).
func urlOrigin(raw string) string {
	if raw == "" || isEnvRef(raw) {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return redacted
	}
	return u.Scheme + "://" + u.Host + "/" + redacted
}

func urlScheme(raw string) string {
	if isEnvRef(raw) {
		return raw
	}
	if i := strings.Index(raw, "://"); i > 0 {
		return raw[:i]
	}
	return redacted
}

// ---------------------------------------------------------------------------
// Layer 2: output scrubbing.
//
// Free-form text from backrest (restic logs, error messages, hook output) may
// echo a secret. Every string returned to the model passes through Scrub,
// which replaces the literal secret values found in the live config, plus
// common credential patterns.
// ---------------------------------------------------------------------------

type Scrubber struct {
	mu      sync.RWMutex
	secrets []string // sorted longest-first
}

func NewScrubber(extra ...string) *Scrubber {
	s := &Scrubber{}
	s.setSecrets(extra)
	return s
}

func (s *Scrubber) setSecrets(in []string) {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		if v == "" || seen[v] || isEnvRef(v) {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	s.mu.Lock()
	s.secrets = out
	s.mu.Unlock()
}

// Update replaces the set of known secrets with those found in cfg plus extra.
func (s *Scrubber) Update(cfg *v1.Config, extra ...string) {
	s.setSecrets(append(collectSecrets(cfg), extra...))
}

var patternRes = []struct {
	re   *regexp.Regexp
	repl string
}{
	// URL userinfo passwords: scheme://user:pass@host
	{userinfoPassRe, "${1}:" + redacted + "@"},
	// KEY=value where the key name looks secret (env dumps, command lines).
	{regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|ACCESS_KEY|API_KEY|PRIVATE_KEY|CREDENTIALS?)[A-Z0-9_]*)=("[^"]*"|'[^']*'|\S+)`), "${1}=" + redacted},
	// Authorization headers.
	{regexp.MustCompile(`(?i)(authorization:\s*(?:basic|bearer)\s+)\S+`), "${1}" + redacted},
	// bcrypt hashes.
	{regexp.MustCompile(`\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}`), redacted},
}

func (s *Scrubber) Scrub(text string) string {
	s.mu.RLock()
	secrets := s.secrets
	s.mu.RUnlock()
	for _, sec := range secrets {
		text = strings.ReplaceAll(text, sec, redacted)
	}
	for _, p := range patternRes {
		text = p.re.ReplaceAllString(text, p.repl)
	}
	return text
}

// collectSecrets gathers every literal secret value in the config.
func collectSecrets(c *v1.Config) []string {
	var out []string
	add := func(v string, minLen int) {
		v = strings.TrimSpace(v)
		if len(v) >= minLen && !isEnvRef(v) {
			out = append(out, v)
		}
	}
	addURL := func(raw string) {
		add(raw, 8)
		u, err := url.Parse(raw)
		if err != nil {
			return
		}
		if p, ok := u.User.Password(); ok {
			add(p, 3)
		}
		if u.User != nil {
			add(u.User.Username(), 12) // some services put the token in the username slot
		}
		// Webhook tokens usually live in the path (Discord, Slack,
		// healthchecks) or the query; treat long segments as secrets.
		for _, seg := range strings.Split(u.Path, "/") {
			add(seg, 16)
		}
		for _, vals := range u.Query() {
			for _, v := range vals {
				add(v, 8)
			}
		}
	}
	flags := func(fs []string) {
		for _, f := range fs {
			if i := strings.IndexAny(f, "= "); i > 0 {
				val := strings.TrimSpace(f[i+1:])
				add(val, 6)
				// "--option=s3.secret=VALUE": also the innermost value.
				if j := strings.LastIndex(val, "="); j >= 0 {
					add(val[j+1:], 6)
				}
			}
		}
	}
	hooks := func(hs []*v1.Hook) {
		for _, h := range hs {
			switch a := h.GetAction().(type) {
			case *v1.Hook_ActionWebhook:
				addURL(a.ActionWebhook.GetWebhookUrl())
			case *v1.Hook_ActionDiscord:
				addURL(a.ActionDiscord.GetWebhookUrl())
			case *v1.Hook_ActionSlack:
				addURL(a.ActionSlack.GetWebhookUrl())
			case *v1.Hook_ActionHealthchecks:
				addURL(a.ActionHealthchecks.GetWebhookUrl())
			case *v1.Hook_ActionShoutrrr:
				addURL(a.ActionShoutrrr.GetShoutrrrUrl())
			case *v1.Hook_ActionGotify:
				add(a.ActionGotify.GetToken(), 3)
			case *v1.Hook_ActionTelegram:
				add(a.ActionTelegram.GetBotToken(), 3)
			}
		}
	}

	for _, r := range c.GetRepos() {
		add(r.GetPassword(), 1)
		for _, e := range r.GetEnv() {
			if _, val, ok := strings.Cut(e, "="); ok {
				add(val, 6)
			}
		}
		flags(r.GetFlags())
		if m := userinfoPassRe.FindStringSubmatch(r.GetUri()); m != nil {
			// m[0] is "://user:pass@"; extract pass.
			s := strings.TrimSuffix(m[0], "@")
			if i := strings.LastIndex(s, ":"); i >= 0 {
				add(s[i+1:], 3)
			}
		}
		hooks(r.GetHooks())
	}
	for _, p := range c.GetPlans() {
		flags(p.GetBackupFlags())
		hooks(p.GetHooks())
	}
	for _, u := range c.GetAuth().GetUsers() {
		add(u.GetPasswordBcrypt(), 1)
	}
	if mh := c.GetMultihost(); mh != nil {
		add(mh.GetIdentity().GetEd25519Priv(), 1)
		for _, t := range mh.GetPairingTokens() {
			add(t.GetSecret(), 1)
		}
		for _, p := range append(mh.GetKnownHosts(), mh.GetAuthorizedClients()...) {
			add(p.GetInitialPairingSecret(), 1)
		}
	}
	return out
}
