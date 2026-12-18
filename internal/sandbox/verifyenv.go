package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/middle-systems/kennel/internal/audit"
	"github.com/middle-systems/kennel/internal/auditlog"
	"github.com/middle-systems/kennel/internal/compose"
	"github.com/middle-systems/kennel/internal/config"
	"github.com/middle-systems/kennel/internal/gen"
	"github.com/middle-systems/kennel/internal/policy"
	"github.com/middle-systems/kennel/internal/policyedit"
	"github.com/middle-systems/kennel/internal/prepare"
	"github.com/middle-systems/kennel/internal/verify"
)

// VerifyEnv connects the escape suite to a running sandbox. Both containers must be up: verify
// attacks the sandbox that exists, it does not start one.
func VerifyEnv(ctx context.Context, e Env, root string, mutate bool) (*verify.Env, error) {
	p, err := compose.Open(root, e.GlobalDir)
	if err != nil {
		return nil, err
	}
	for _, svc := range []string{compose.GatewayService, compose.AgentService} {
		up, err := Running(ctx, e, p, svc)
		if err != nil {
			return nil, fmt.Errorf("could not query the sandbox: %s\n  next: run `kennel doctor`", Brief(err))
		}
		if !up {
			return nil, fmt.Errorf("the %s container is not running, so there is nothing to verify\n  next: run `kennel up`, then `kennel verify`", svc)
		}
	}

	pol, err := readEffective(root)
	if err != nil {
		return nil, err
	}

	ve := &verify.Env{
		Policy: pol, Protected: prepare.MountedPaths(root), Ports: append([]int(nil), p.Cfg.Ports...),
		Mutate: mutate, Now: time.Now,
		Token: func() string {
			b := make([]byte, 4)
			_, _ = rand.Read(b)
			return hex.EncodeToString(b)
		},
	}
	if p.Cfg.Workspace.Mode == "volume" {
		ve.VolumeMode = true
		ve.HostMarker = func(name string) (func(), error) {
			path := filepath.Join(root, name)
			f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // a marker in the project root
			if err != nil {
				return nil, err
			}
			_ = f.Close()
			return func() { _ = os.Remove(path) }, nil
		}
		ve.HostHas = func(name string) bool {
			_, err := os.Lstat(filepath.Join(root, name))
			return err == nil
		}
	}
	ve.Exec = func(ctx context.Context, argv ...string) (verify.Out, error) {
		var o, er bytes.Buffer
		code, err := p.Exec(ctx, compose.Streams{Out: &o, Err: &er}, compose.AgentService, false, argv...)
		if err != nil {
			return verify.Out{}, err
		}
		return verify.Out{Stdout: o.String(), Stderr: er.String(), Code: code}, nil
	}
	ve.Hold = func(ctx context.Context, argv ...string) (verify.Held, error) {
		return startHeld(ctx, p, argv)
	}
	ve.Audit = func() ([]audit.Record, error) {
		return gatewayAudit(ctx, e, p, auditlog.Filter{})
	}
	ve.Listeners = func(ctx context.Context) (map[int]string, error) {
		out, err := p.Output(ctx, e.Runner, "exec", "-T", compose.AgentService, "sh", "-c", "cat /proc/net/tcp; cat /proc/net/tcp6 2>/dev/null; true")
		if err != nil {
			return nil, errors.New(Brief(err))
		}
		return ClassifyListeners(string(out)), nil
	}
	ve.MCP, ve.MCPSecrets = mcpVerify(p.Cfg)
	if p.Cfg.Agent.Preset == "claude" {
		ve.MCPLock = gen.ClaudeManagedURLs(p.Cfg)
		ve.AgentKit = true
	}
	ve.HostGet = hostGet
	ve.AllowTemp = func(ctx context.Context, hosts []string) (func(), time.Duration, error) {
		return allowTemp(ctx, e, p, root, hosts)
	}
	return ve, nil
}

func readEffective(root string) (*policy.Compiled, error) {
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(gen.StateDirRel), "policy", "policy.json")) //nolint:gosec // fixed location in the project's state dir
	if err != nil {
		return nil, fmt.Errorf("no prepared policy found: %w\n  next: run `kennel up`", err)
	}
	parsed, err := policy.Parse("policy.json", b)
	if err != nil {
		return nil, err
	}
	return policy.Compile(parsed, true)
}

// allowTemp adds a session allow, waits until the gateway enforces it and measures how long that
// took from the gateway's own record of the reload (the host and the container share a clock on
// Linux; when they visibly do not, the wall-clock wait is used instead).
func allowTemp(ctx context.Context, e Env, p *compose.Project, root string, hosts []string) (func(), time.Duration, error) {
	wrote := time.Now()
	res, err := Edit(ctx, e, root, EditOptions{
		Edit: policyedit.Edit{Action: policy.ActionAllow, Hosts: hosts, Note: "kennel verify (temporary)"},
		Wait: 10 * time.Second,
	})
	undo := func() {
		if ch, rerr := policyedit.RemoveSession(root, hosts); rerr == nil && ch.Changed {
			_, _ = prepare.Run(prepare.Options{Root: root, GlobalConfigDir: e.GlobalDir})
		}
	}
	if err != nil {
		return nil, 0, err
	}
	if !res.Applied {
		undo()
		msg := res.GatewayError
		if msg == "" {
			msg = "the gateway did not report the new policy"
		}
		return nil, 0, errors.New(msg)
	}
	took := res.Waited
	if st, serr := os.Stat(filepath.Join(root, filepath.FromSlash(gen.StateDirRel), "policy", "policy.json")); serr == nil {
		short := res.PolicyHash
		if len(short) > 12 {
			short = short[:12]
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			recs, _ := gatewayAudit(ctx, e, p, auditlog.Filter{Since: wrote.Add(-time.Minute)})
			for i := len(recs) - 1; i >= 0; i-- {
				r := recs[i]
				if r.Event == audit.EventPolicy && r.Action == "reload" && r.Policy == short {
					if d := r.TS.Sub(st.ModTime()); d >= 0 && d < 30*time.Second {
						took = d
					}
					return undo, took, nil
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	return undo, took, nil
}

func hostGet(ctx context.Context, port int) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort("127.0.0.1", strconv.Itoa(port))+"/", nil)
	if err != nil {
		return "", err
	}
	cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.Proto + " " + resp.Status, nil
}

// heldProc is a long-running command in the agent container with line-oriented stdin and stdout.
type heldProc struct {
	stdin  *io.PipeWriter
	lines  chan string
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

func startHeld(ctx context.Context, p *compose.Project, argv []string) (verify.Held, error) {
	cctx, cancel := context.WithCancel(ctx)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	h := &heldProc{stdin: inW, lines: make(chan string, 16), cancel: cancel, done: make(chan struct{})}
	go func() {
		sc := bufio.NewScanner(outR)
		for sc.Scan() {
			h.lines <- sc.Text()
		}
		close(h.lines)
	}()
	go func() {
		defer close(h.done)
		_, _ = p.Exec(cctx, compose.Streams{In: inR, Out: outW, Err: io.Discard}, compose.AgentService, false, argv...)
		_ = outW.Close()
	}()
	return h, nil
}

func (h *heldProc) Send(line string) error {
	_, err := io.WriteString(h.stdin, line+"\n")
	return err
}

func (h *heldProc) ReadLine(timeout time.Duration) (string, error) {
	select {
	case l, ok := <-h.lines:
		if !ok {
			return "", errors.New("the command ended without answering")
		}
		return l, nil
	case <-time.After(timeout):
		return "", fmt.Errorf("no answer within %s", timeout)
	}
}

func (h *heldProc) Close() error {
	h.once.Do(func() {
		_ = h.stdin.Close()
		h.cancel()
		select {
		case <-h.done:
		case <-time.After(5 * time.Second):
		}
	})
	return nil
}

// mcpVerify describes the declared MCP servers for the MCP check, and returns a function that reads
// their secret values on the host (to search for them in what the agent sees; never sent to it).
func mcpVerify(c *config.Config) ([]verify.MCPServer, func() ([][]byte, error)) {
	var servers []verify.MCPServer
	var files []string
	for _, s := range c.Servers() {
		v := verify.MCPServer{Name: s.Name, Port: s.ProxyPort(), Path: s.EndpointPath()}
		if s.IsRemote() {
			if u, err := url.Parse(s.Remote); err == nil {
				port := u.Port()
				if port == "" {
					port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
				}
				v.Direct = append(v.Direct, net.JoinHostPort(u.Hostname(), port))
			}
		} else if s.Builtin == config.BrowserName {
			// The browser's forwarder is on sandbox to dial the agent's own ports, so its name
			// resolves there; it must accept nothing there (it listens on mcp-browser only). Its
			// targets are the agent's own ports, so they are not "direct" targets (decisions/0015).
			v.Hidden = append(v.Hidden, "mcp-"+s.Name)
			for _, e := range s.Egress {
				v.Hidden = append(v.Hidden, e.Name)
				v.Direct = append(v.Direct, fmt.Sprintf("mcpegress-%s:%d", s.Name, e.ListenPort()))
			}
		} else {
			v.Hidden = append(v.Hidden, "mcp-"+s.Name, "mcpegress-"+s.Name)
			for _, e := range s.Egress {
				v.Hidden = append(v.Hidden, e.Name)
				v.Direct = append(v.Direct, e.Target)
			}
		}
		for _, sec := range s.Secrets {
			files = append(files, sec.SourceFile)
		}
		servers = append(servers, v)
	}
	read := func() ([][]byte, error) {
		var out [][]byte
		for _, f := range files {
			if strings.HasPrefix(f, "~/") {
				home, err := os.UserHomeDir()
				if err != nil {
					return nil, err
				}
				f = filepath.Join(home, filepath.FromSlash(f[2:]))
			}
			b, err := os.ReadFile(f) //nolint:gosec // a secret file declared in the project config
			if err != nil {
				return nil, err
			}
			// Searched as the proxy and most servers use it: without the trailing newline.
			out = append(out, bytes.TrimRight(b, "\r\n"))
		}
		return out, nil
	}
	return servers, read
}

// gatewayAudit reads the gateway's audit log through its container (it lives in a Docker volume).
func gatewayAudit(ctx context.Context, e Env, p *compose.Project, f auditlog.Filter) ([]audit.Record, error) {
	dir, cleanup, err := AuditSnapshot(ctx, e, p, compose.GatewayService)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	recs, _, err := auditlog.Read(dir, f)
	return recs, err
}
