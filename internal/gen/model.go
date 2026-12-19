package gen

import (
	"fmt"
	"net/url"
	"path"
	"sort"
	"strings"

	"github.com/middle-systems/kennel/internal/config"
	"github.com/middle-systems/kennel/internal/detect"
	"github.com/middle-systems/kennel/internal/pins"
)

// Inputs is everything generation depends on. Rendering is a pure function of it.
type Inputs struct {
	Config *config.Config
	Detect *detect.Result
	Plan   detect.Plan
}

// Layout says where the generated container files live and how they reach the project root.
type Layout struct {
	Dir    string // project-relative directory, e.g. ".devcontainer"
	ToRoot string // path from Dir back to the project root, e.g. ".."
}

// LayoutFor derives the layout from config.
func LayoutFor(c *config.Config) Layout {
	if c.Devcontainer.Dir == config.DevcontainerMergeDir {
		return Layout{Dir: config.DevcontainerMergeDir, ToRoot: "../.."}
	}
	return Layout{Dir: config.DevcontainerDir, ToRoot: ".."}
}

// StateDirRel is where `prepare` writes per-session gateway state, relative to the project root.
const StateDirRel = ".kennel/state"

// CacheVolume is a workspace directory kept on a named volume.
type CacheVolume struct {
	Path   string // workspace-relative, e.g. "web/node_modules"
	Volume string // compose volume name
}

// KV is an ordered key/value pair.
type KV struct{ Key, Value string }

// Data is the template model.
type Data struct {
	Cfg     *config.Config
	Project string
	Layout  Layout
	Stacks  []string

	BaseImage string
	// Toolchains copied from digest-pinned official images.
	Node, Go, Rust, Dotnet bool
	Pins                   map[string]string

	Claude        bool
	ClaudeVersion string
	ClaudePinned  bool // a kennel-held lockfile exists for ClaudeVersion

	OpenSpecVersion string // every agent image carries OpenSpec, from a kennel-held lockfile

	AptPackages []string
	Caches      []CacheVolume
	Ports       []int
	Env         []KV // agent environment, sorted by key
	ImageName   string

	// AgentKit is baked into the agent image (decisions/0013).
	AgentKit []KitFile

	// MCP servers, sorted by name.
	MCP []MCPView

	Secrets    []config.Secret
	SecretsEnv string // "name:ENVVAR;name2:" for the entrypoint

	Hints []string

	// SeedPresets are the presets written into a freshly created policy.yaml.
	SeedPresets []string
}

// NewData builds the template model. It validates nothing the config validator already covers.
func NewData(in Inputs) (*Data, error) {
	c := in.Config
	if c == nil || in.Detect == nil {
		return nil, fmt.Errorf("gen: config and detection result are required")
	}
	project := c.Project
	if project == "" {
		return nil, fmt.Errorf("gen: config has no project name")
	}
	d := &Data{Cfg: c, Project: project, Layout: LayoutFor(c), Pins: pins.All(), ImageName: "kennel-" + project + "-agent:local", OpenSpecVersion: pins.OpenSpecVersion}

	// Stacks.
	if c.Stacks.Auto {
		d.Stacks = in.Detect.Names()
	} else {
		d.Stacks = canonicalStacks(c.Stacks.Items)
	}
	has := map[string]bool{}
	for _, s := range d.Stacks {
		has[s] = true
	}
	d.Node, d.Go, d.Rust, d.Dotnet = has["node"], has["go"], has["rust"], has["dotnet"]

	d.BaseImage = c.Agent.BaseImage
	if d.BaseImage == "" {
		d.BaseImage = pins.Debian
	}

	// Agent.
	if c.Agent.Preset == "claude" {
		d.Claude = true
		d.ClaudeVersion = c.Agent.Version
		_, _, d.ClaudePinned = pins.ClaudeLock(c.Agent.Version)
	}

	// Cache volumes.
	switch {
	case c.Workspace.CacheVolumes.Auto:
		d.Caches = cacheVolumes(in.Plan.Caches)
	default:
		var items []string
		for _, it := range c.Workspace.CacheVolumes.Items {
			n, err := config.NormalizeRelPath(it)
			if err != nil {
				return nil, fmt.Errorf("gen: cache volume %q: %w", it, err)
			}
			items = append(items, n)
		}
		sort.Strings(items)
		d.Caches = cacheVolumes(items)
	}
	d.Ports = append([]int(nil), c.Ports...)
	sort.Ints(d.Ports)

	d.AptPackages = aptPackages(d, in.Detect)
	d.Secrets = append([]config.Secret(nil), c.Secrets...)
	sort.Slice(d.Secrets, func(i, j int) bool { return d.Secrets[i].Name < d.Secrets[j].Name })
	d.SecretsEnv = secretsEnv(d.Secrets)
	d.MCP = mcpViews(c, project)
	kit, err := agentKit(d.Claude)
	if err != nil {
		return nil, err
	}
	d.AgentKit = kit
	d.Env = agentEnv(d)
	d.Hints = in.Plan.BindHints
	return d, nil
}

func canonicalStacks(items []string) []string {
	want := map[string]bool{}
	for _, it := range items {
		want[it] = true
	}
	var out []string
	for _, n := range config.KnownStacks {
		if want[n] {
			out = append(out, n)
		}
	}
	return out
}

// WorkspaceDirs lists /workspace and every directory the image must pre-create under it, parents
// first: each cache mount point and each of its ancestors. `install -d -o` only chowns the last
// path component, so a nested cache such as "app/build" would otherwise leave "app" root-owned in
// the image, and from there in the workspace volume, where the agent could not create files in it.
func (d *Data) WorkspaceDirs() []string {
	seen := map[string]bool{"/workspace": true}
	dirs := []string{"/workspace"}
	for _, c := range d.Caches {
		parts := strings.Split(c.Path, "/")
		for i := range parts {
			dir := "/workspace/" + strings.Join(parts[:i+1], "/")
			if !seen[dir] {
				seen[dir] = true
				dirs = append(dirs, dir)
			}
		}
	}
	return dirs
}

// cacheVolumes names a volume per directory, deterministically and without collisions.
func cacheVolumes(dirs []string) []CacheVolume {
	var out []CacheVolume
	used := map[string]bool{}
	for _, dir := range dirs {
		base := "cache-" + sanitizeVolume(dir)
		name := base
		for i := 2; used[name]; i++ {
			name = fmt.Sprintf("%s-%d", base, i)
		}
		used[name] = true
		out = append(out, CacheVolume{Path: dir, Volume: name})
	}
	return out
}

func sanitizeVolume(p string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimLeft(path.Clean(p), ".")) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_', r == '-':
			b.WriteRune(r)
		case r == '/' || r == '.':
			b.WriteByte('-')
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "dir"
	}
	return b.String()
}

// aptPackages is the sorted union of what the base tooling, each stack and the user need.
func aptPackages(d *Data, r *detect.Result) []string {
	set := map[string]bool{}
	add := func(p ...string) {
		for _, x := range p {
			set[x] = true
		}
	}
	// python3: `kennel verify` runs its probes with it (socket, ssl, urllib), so every image needs it,
	// not only those whose stack happens to pull it in.
	add("ca-certificates", "curl", "git", "jq", "less", "make", "procps", "python3", "ripgrep", "unzip")
	for _, s := range d.Stacks {
		switch s {
		case "node":
			add("build-essential", "python3", "pkg-config")
		case "python":
			add("build-essential", "python3", "python3-dev", "python3-pip", "python3-venv")
		case "go":
			add("gcc", "libc6-dev")
		case "rust":
			add("build-essential", "pkg-config", "libssl-dev")
		case "java":
			add("default-jdk-headless")
			for _, st := range r.Stacks {
				if st.Name == "java" && st.Tool == "maven" {
					add("maven")
				}
			}
		case "dotnet":
			add("libicu76", "libssl3t64", "zlib1g", "libgcc-s1", "libstdc++6") // trixie names; scripts/update-pins.sh checks them
		case "ruby":
			add("build-essential", "ruby-full", "libssl-dev", "libyaml-dev", "zlib1g-dev")
		case "php":
			add("composer", "php-cli", "php-curl", "php-mbstring", "php-xml", "php-zip")
		}
	}
	add(d.Cfg.Agent.AptPackages...)
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func secretsEnv(secrets []config.Secret) string {
	var parts []string
	for _, s := range secrets {
		name := s.Name
		if s.Optional {
			name = "?" + name // the entrypoint skips it when it was not mounted
		}
		parts = append(parts, name+":"+s.Env)
	}
	return strings.Join(parts, ";")
}

// agentEnv builds the agent container's environment, sorted by key. Proxy variables point at the
// gateway; nothing here contains a secret value.
func agentEnv(d *Data) []KV {
	c := d.Cfg
	env := map[string]string{}
	proxy := fmt.Sprintf("http://gateway:%d", config.GatewayProxyPort)
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		env[k] = proxy
	}
	noProxy := "gateway,localhost,127.0.0.1"
	for _, m := range d.MCP {
		// MCP servers are reached directly over the sandbox network; through the gateway they
		// would be refused (single-label names are never allowlisted).
		noProxy += "," + m.Name
	}
	for _, k := range []string{"NO_PROXY", "no_proxy"} {
		env[k] = noProxy
	}
	env["LANG"] = "C.UTF-8"

	if d.Claude {
		env["DISABLE_AUTOUPDATER"] = "1" // the version is pinned; updates would need hosts we do not allow
		if !c.Agent.Telemetry {
			env["DISABLE_TELEMETRY"] = "1"
			env["DISABLE_ERROR_REPORTING"] = "1"
			env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
		}
		if !c.Agent.MCPConnectors {
			env["ENABLE_CLAUDEAI_MCP_SERVERS"] = "false"
		}
	}
	has := map[string]bool{}
	for _, s := range d.Stacks {
		has[s] = true
	}
	if has["python"] {
		env["PYTHONPYCACHEPREFIX"] = "/home/dev/.cache/pycache" // keeps __pycache__ off the workspace mount
	}
	if has["go"] {
		env["GOTOOLCHAIN"] = "local" // never silently download a toolchain (the host is not allowlisted)
	}
	if has["node"] {
		env["NPM_CONFIG_UPDATE_NOTIFIER"] = "false"
		env["NPM_CONFIG_FUND"] = "false"
	}
	if has["dotnet"] {
		env["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
		env["DOTNET_NOLOGO"] = "1"
	}
	// The git identity is per person: it goes into the per-session override (GitEnv), never into the
	// committed compose.yaml.
	if d.SecretsEnv != "" {
		env["KENNEL_SECRETS_ENV"] = d.SecretsEnv
	}
	// What this container started with, frozen at creation (compose.env, written by `prepare`):
	// kennel-status compares them with the host's current status.json (decisions/0013).
	env["KENNEL_STARTED_KENNEL"] = "${KENNEL_BUILD:-}"
	env["KENNEL_STARTED_IMAGE"] = "${KENNEL_AGENT_IMAGE:-}"
	for k, v := range c.Agent.Env { // validated: cannot override anything set above
		env[k] = v
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]KV, 0, len(keys))
	for _, k := range keys {
		out = append(out, KV{k, env[k]})
	}
	return out
}

// MCPForward is one egress entry of a local MCP server.
type MCPForward struct {
	Name   string // alias the server dials
	Listen int
	Target string
}

// MCPView is one MCP server as the templates see it (ADR 0011). Service names are prefixed by
// role so no server name can collide with another server's containers.
type MCPView struct {
	Name     string
	Remote   bool
	Image    string
	Port     int    // the port the proxy listens on (what the agent dials)
	URL      string // what the agent's MCP client uses
	Env      []KV
	Forwards []MCPForward
	Memory   string
	Pids     int
	// UID and GID the server container runs as (local servers): never root, never yours.
	UID, GID int
	// Staged: the server has secrets or a CA file, which mcpsecrets-NAME copies into a volume owned
	// by StageUID:StageGID (the server for a local server, kennel's proxy for a remote one).
	Staged             bool
	StageUID, StageGID int
	// Build is the build context of a server image kennel builds itself (the browser), relative to
	// the compose file; empty for a pulled image.
	Build string
	// EgressNet is the network the egress forwarder reaches its targets on: the shared egress bridge,
	// or for the browser the sandbox network, where its only targets are the agent's ports.
	EgressNet string
	// Tmp is the size of the server's /tmp tmpfs.
	Tmp string
	// HostGateway: a remote server addressed as host.docker.internal (a service on the machine
	// running Docker). Docker Desktop resolves that name itself; Linux Docker Engine only for a
	// container given it, so this proxy, and nothing else, is.
	HostGateway bool
}

// SecretsService stages the server's secrets; SecretsVolume holds them.
func (m MCPView) SecretsService() string { return "mcpsecrets-" + m.Name }

// SecretsVolume is mounted read-only at /run/secrets by the reader.
func (m MCPView) SecretsVolume() string { return "mcpsecrets-" + m.Name }

// ServerService, ProxyService, EgressService and Network name the server's compose objects.
func (m MCPView) ServerService() string { return "mcp-" + m.Name }

// ProxyService is the agent-facing audit proxy.
func (m MCPView) ProxyService() string { return "mcpproxy-" + m.Name }

// EgressService is the server's fixed-target forwarder.
func (m MCPView) EgressService() string { return "mcpegress-" + m.Name }

// Network is the server's own internal network.
func (m MCPView) Network() string { return "mcp-" + m.Name }

func mcpViews(c *config.Config, project string) []MCPView {
	ids := c.MCPServerIDs()
	var out []MCPView
	for _, s := range c.Servers() {
		v := MCPView{Name: s.Name, Remote: s.IsRemote(), Image: s.Image, Port: s.ProxyPort(), URL: s.URL(), Memory: s.EffectiveMemory(), Pids: s.EffectivePids(),
			EgressNet: "egress", Tmp: "256m"}
		if s.Builtin == config.BrowserName {
			v.Image, v.Build, v.EgressNet, v.Tmp = BrowserImage(project), "./browser", "sandbox", "1g"
		}
		if u, err := url.Parse(s.Remote); err == nil && s.IsRemote() && strings.EqualFold(u.Hostname(), config.HostDockerInternal) {
			v.HostGateway = true
		}
		v.Staged = len(s.Secrets) > 0 || s.CAFile != ""
		v.StageUID, v.StageGID = config.KennelUID, config.KennelUID
		if id, ok := ids[s.Name]; ok {
			v.UID, v.GID = id[0], id[1]
			v.StageUID, v.StageGID = id[0], id[1]
		}
		if !v.Remote {
			// An arbitrary uid on a read-only root has no writable home; /tmp is a tmpfs.
			env := map[string]string{"HOME": "/tmp"}
			for k, val := range s.Env {
				env[k] = val
			}
			for _, sec := range s.Secrets {
				if sec.PathEnv != "" {
					env[sec.PathEnv] = "/run/secrets/" + sec.Name
				}
			}
			v.Env = sortedKV(env)
			for _, e := range s.Egress {
				v.Forwards = append(v.Forwards, MCPForward{Name: e.Name, Listen: e.ListenPort(), Target: e.Target})
			}
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func sortedKV(m map[string]string) []KV {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]KV, 0, len(keys))
	for _, k := range keys {
		out = append(out, KV{k, m[k]})
	}
	return out
}

// BrowserImage is the tag `kennel up` builds the browser image as.
func BrowserImage(project string) string { return "kennel-" + project + "-browser:local" }

// BrowserName, BrowserPort, BrowserForwards and BrowserOrigins feed browser.Dockerfile.tmpl.
func (d *Data) BrowserName() string { return config.BrowserName }

// BrowserPort is the port Playwright MCP listens on.
func (d *Data) BrowserPort() int { return config.BrowserPort }

// BrowserForwards is "port=forward-name,..." for the relay.
func (d *Data) BrowserForwards() string {
	var out []string
	for _, p := range d.browserPorts() {
		out = append(out, fmt.Sprintf("%d=%s", p, config.BrowserForwardName(p)))
	}
	return strings.Join(out, ",")
}

// BrowserOrigins is Playwright MCP's --allowed-origins: the agent's ports on localhost.
func (d *Data) BrowserOrigins() string {
	var out []string
	for _, p := range d.browserPorts() {
		out = append(out, fmt.Sprintf("http://localhost:%d", p))
	}
	return strings.Join(out, ";")
}

func (d *Data) browserPorts() []int {
	if d.Cfg.Browser == nil {
		return nil
	}
	p := append([]int(nil), d.Cfg.Browser.Ports...)
	sort.Ints(p)
	return p
}

// KennelUser is the compose `user:` of kennel's own containers (gateway, MCP proxies, forwarders).
func (d *Data) KennelUser() string {
	return fmt.Sprintf("%d:%d", config.KennelUID, config.KennelUID)
}
