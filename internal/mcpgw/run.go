package mcpgw

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/middle-systems/kennel/internal/audit"
)

// Process defaults.
const (
	// DefaultAdmin is the loopback-only health endpoint. Each proxy and egress process runs in its
	// own container, so they can all use the same address.
	DefaultAdmin         = "127.0.0.1:3129"
	DefaultShutdownGrace = 10 * time.Second
)

// RunOptions configures RunProxy and RunEgress.
type RunOptions struct {
	ConfigPath    string
	AuditDir      string
	AuditMaxSize  int64
	AuditMaxFiles int
	// Admin is the health listen address; it must be a loopback IP literal.
	Admin         string
	ShutdownGrace time.Duration
	Logger        *slog.Logger
	// OnListening is called once the listeners are bound (tests use ephemeral ports). For the
	// proxy, main is the MCP listener; for egress it is nil.
	OnListening func(main, admin net.Addr)
}

func (o *RunOptions) defaults() error {
	if o.ConfigPath == "" {
		return errors.New("mcpgw: --config is required")
	}
	if o.AuditDir == "" {
		return errors.New("mcpgw: --audit-dir is required")
	}
	if o.Admin == "" {
		o.Admin = DefaultAdmin
	}
	if o.ShutdownGrace <= 0 {
		o.ShutdownGrace = DefaultShutdownGrace
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return ValidateAdminAddr(o.Admin)
}

// ValidateAdminAddr refuses anything but a literal loopback address: the health surface is never
// exposed on a network a client can reach.
func ValidateAdminAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("admin address %q: %w", addr, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return fmt.Errorf("admin address %q must be a loopback IP literal (e.g. %s)", addr, DefaultAdmin)
	}
	return nil
}

// RunProxy starts an MCP proxy from its config file and blocks until ctx ends.
func RunProxy(ctx context.Context, o RunOptions) error {
	if err := o.defaults(); err != nil {
		return err
	}
	cfg, err := LoadProxy(o.ConfigPath)
	if err != nil {
		return fmt.Errorf("mcpgw: %w", err)
	}
	aud, err := audit.Open(audit.Options{Dir: o.AuditDir, MaxSize: o.AuditMaxSize, MaxFiles: o.AuditMaxFiles})
	if err != nil {
		return fmt.Errorf("mcpgw: %w", err)
	}
	defer func() { _ = aud.Close() }()
	p, err := NewProxy(ProxyOptions{Config: cfg, Audit: aud, Logger: o.Logger, Now: aud.Now})
	if err != nil {
		return err
	}
	defer p.Close()

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("mcpgw: listen on %s: %w", cfg.Listen, err)
	}
	adminLn, err := lc.Listen(ctx, "tcp", o.Admin)
	if err != nil {
		_ = ln.Close()
		return fmt.Errorf("mcpgw: listen on %s: %w", o.Admin, err)
	}
	// No WriteTimeout: SSE streams are long-lived by design. Slow-header clients are still bounded.
	srv := &http.Server{Handler: p, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second,
		MaxHeaderBytes: 64 << 10, ErrorLog: slog.NewLogLogger(o.Logger.Handler(), slog.LevelWarn)}
	admin := &http.Server{Handler: healthMux(func() bool { return true }), ReadHeaderTimeout: 5 * time.Second}

	authNote := "none"
	if cfg.Auth != nil {
		authNote = cfg.Auth.Header + " (from secret file)"
	}
	o.Logger.Info("mcp-proxy listening", slog.String("server", cfg.Name), slog.String("listen", ln.Addr().String()),
		slog.String("path", cfg.Path), slog.String("upstream", cfg.Upstream), slog.String("auth", authNote),
		slog.Int("tools_allow", len(cfg.Tools.Allow)), slog.Int("tools_deny", len(cfg.Tools.Deny)))
	if o.OnListening != nil {
		o.OnListening(ln.Addr(), adminLn.Addr())
	}
	return serveUntil(ctx, o, func() error { return srv.Serve(ln) }, adminLn, admin, func(c context.Context) error { return srv.Shutdown(c) })
}

// RunEgress starts an egress forwarder from its config file and blocks until ctx ends.
func RunEgress(ctx context.Context, o RunOptions) error {
	if err := o.defaults(); err != nil {
		return err
	}
	cfg, err := LoadEgress(o.ConfigPath)
	if err != nil {
		return fmt.Errorf("mcpgw: %w", err)
	}
	aud, err := audit.Open(audit.Options{Dir: o.AuditDir, MaxSize: o.AuditMaxSize, MaxFiles: o.AuditMaxFiles})
	if err != nil {
		return fmt.Errorf("mcpgw: %w", err)
	}
	defer func() { _ = aud.Close() }()
	eg, err := NewEgress(EgressOptions{Config: cfg, Audit: aud, Logger: o.Logger})
	if err != nil {
		return err
	}
	var lc net.ListenConfig
	adminLn, err := lc.Listen(ctx, "tcp", o.Admin)
	if err != nil {
		return fmt.Errorf("mcpgw: listen on %s: %w", o.Admin, err)
	}
	admin := &http.Server{Handler: healthMux(eg.Ready), ReadHeaderTimeout: 5 * time.Second}
	if o.OnListening != nil {
		o.OnListening(nil, adminLn.Addr())
	}
	egCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	return serveUntil(ctx, o, func() error { return eg.Run(egCtx) }, adminLn, admin, func(context.Context) error {
		cancel()
		return nil
	})
}

func serveUntil(ctx context.Context, o RunOptions, serve func() error, adminLn net.Listener, admin *http.Server, shutdown func(context.Context) error) error {
	errc := make(chan error, 2)
	go func() {
		if err := serve(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}()
	go func() {
		if err := admin.Serve(adminLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}()
	var runErr error
	select {
	case <-ctx.Done():
		o.Logger.Info("shutting down", slog.Duration("grace", o.ShutdownGrace))
	case runErr = <-errc:
		o.Logger.Error("server stopped unexpectedly", slog.Any("err", runErr))
	}
	sctx, cancel := context.WithTimeout(context.Background(), o.ShutdownGrace)
	defer cancel()
	_ = admin.Shutdown(sctx)
	if err := shutdown(sctx); err != nil && runErr == nil && !errors.Is(err, context.DeadlineExceeded) {
		runErr = err
	}
	return runErr
}

func healthMux(ready func() bool) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{\"status\":\"ok\"}\n"))
	})
	return mux
}

// Healthcheck returns nil if the local process reports healthy. The image has no shell or curl,
// so Docker's health check runs `kennel mcp-proxy healthcheck` / `kennel mcp-egress healthcheck`.
func Healthcheck(ctx context.Context, admin string) error {
	if err := ValidateAdminAddr(admin); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+admin+"/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unhealthy: %s", resp.Status)
	}
	return nil
}
