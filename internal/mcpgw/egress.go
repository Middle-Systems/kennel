package mcpgw

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/middle-systems/kennel/internal/audit"
	"github.com/middle-systems/kennel/internal/proxy"
)

// DefaultEgressMaxConns bounds concurrent relayed connections per egress process.
const DefaultEgressMaxConns = 64

// RecordSink receives connection audit records. kennel's audit.Logger satisfies it.
type RecordSink interface {
	Log(r audit.Record) error
}

// EgressOptions configures NewEgress.
type EgressOptions struct {
	Config      *EgressConfig
	Audit       RecordSink
	Logger      *slog.Logger
	Resolver    proxy.Resolver // nil = system resolver; results are always vetted
	MaxConns    int
	DialTimeout time.Duration
	// OnListening receives each bound listener's address (tests use ephemeral ports).
	OnListening func(f Forward, addr net.Addr)
}

// DefaultBindWait is how long start-up waits for Docker's DNS to know the forward aliases.
const DefaultBindWait = 15 * time.Second

// Egress relays each declared port to its declared target and nowhere else. It parses nothing a
// client sends, so no input can choose a destination.
//
// The egress container sits on two networks: the MCP server's internal network, where the
// forward names are its Docker aliases, and the shared egress bridge, which reaches the target.
// Listeners are bound only to this container's address on the server's network, so nothing on the
// egress bridge (the gateway, other servers' remote proxies) can use the forwards.
type Egress struct {
	o      EgressOptions
	sem    chan struct{}
	active atomic.Int64
	ready  atomic.Bool

	// Test seams, unexported so the guard and the bind restriction cannot be configured away.
	dialIP     proxy.DialFunc
	lookup     func(ctx context.Context, host string) ([]netip.Addr, error)
	localAddrs func() ([]netip.Addr, error)
	bindWait   time.Duration
}

// NewEgress validates the configuration.
func NewEgress(o EgressOptions) (*Egress, error) {
	if o.Config == nil {
		return nil, errors.New("mcpgw: egress config is required")
	}
	if err := o.Config.Validate(); err != nil {
		return nil, fmt.Errorf("mcpgw: %w", err)
	}
	if o.Audit == nil {
		return nil, errors.New("mcpgw: an audit sink is required")
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Resolver == nil {
		o.Resolver = net.DefaultResolver
	}
	if o.MaxConns <= 0 {
		o.MaxConns = DefaultEgressMaxConns
	}
	if o.DialTimeout <= 0 {
		o.DialTimeout = DefaultDialTimeout
	}
	return &Egress{o: o, sem: make(chan struct{}, o.MaxConns), dialIP: proxy.NewDialFunc(allowPrivate),
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		localAddrs: interfaceAddrs, bindWait: DefaultBindWait}, nil
}

func interfaceAddrs() ([]netip.Addr, error) {
	ifas, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range ifas {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out, nil
}

// bindAddrs finds this container's address(es) on the MCP server's network: the first forward's
// name is a Docker alias that exists only there, so its answers that are also local interface
// addresses are exactly the addresses to listen on. Docker's DNS can lag container start, so the
// lookup is retried for bindWait.
func (e *Egress) bindAddrs(ctx context.Context) ([]netip.Addr, error) {
	name := e.o.Config.Forwards[0].Name
	deadline := time.Now().Add(e.bindWait)
	var lastErr error
	for {
		local, err := e.localAddrs()
		if err != nil {
			return nil, fmt.Errorf("mcpgw: list interface addresses: %w", err)
		}
		isLocal := map[netip.Addr]bool{}
		for _, a := range local {
			isLocal[a.WithZone("").Unmap()] = true
		}
		lctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		answers, err := e.lookup(lctx, name)
		cancel()
		var out []netip.Addr
		for _, a := range answers {
			a = a.WithZone("").Unmap()
			if isLocal[a] && !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
		if len(out) > 0 {
			return out, nil
		}
		lastErr = err
		if time.Now().After(deadline) || ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(250 * time.Millisecond):
		}
	}
	msg := fmt.Sprintf("mcpgw: forward name %q does not resolve to an address of this container; the egress container must be attached to the MCP server's network with that alias", name)
	if lastErr != nil {
		return nil, fmt.Errorf("%s (last lookup error: %w)", msg, lastErr)
	}
	return nil, errors.New(msg)
}

// Active reports the number of relayed connections right now.
func (e *Egress) Active() int { return int(e.active.Load()) }

// Ready reports whether every listener is bound.
func (e *Egress) Ready() bool { return e.ready.Load() }

// Run listens on every forward's port and blocks until ctx ends or a listener fails.
func (e *Egress) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	bind, err := e.bindAddrs(ctx)
	if err != nil {
		return err
	}
	type listener struct {
		ln net.Listener
		f  Forward
	}
	var lc net.ListenConfig
	var lns []listener
	closeAll := func() {
		for _, l := range lns {
			_ = l.ln.Close()
		}
	}
	for _, f := range e.o.Config.Forwards {
		for _, a := range bind {
			ln, err := lc.Listen(ctx, "tcp", netip.AddrPortFrom(a, uint16(f.Listen)).String()) // #nosec G115 -- validated 1-65535
			if err != nil {
				closeAll()
				return fmt.Errorf("mcpgw: listen for %s on %s port %d: %w", f.Name, a, f.Listen, err)
			}
			lns = append(lns, listener{ln, f})
			if e.o.OnListening != nil {
				e.o.OnListening(f, ln.Addr())
			}
		}
		e.o.Logger.Info("egress forward", slog.String("name", f.Name), slog.Any("bind", bind), slog.Int("listen", f.Listen), slog.String("target", f.Target))
	}
	e.ready.Store(true)
	defer e.ready.Store(false)

	var wg sync.WaitGroup
	errc := make(chan error, len(lns))
	for _, l := range lns {
		wg.Add(1)
		go func(l listener) {
			defer wg.Done()
			errc <- e.serve(ctx, l.ln, l.f)
		}(l)
	}
	go func() {
		<-ctx.Done()
		closeAll()
	}()
	err = <-errc
	cancel()
	wg.Wait()
	if ctx.Err() != nil && (err == nil || errors.Is(err, net.ErrClosed)) {
		return nil
	}
	return err
}

func (e *Egress) serve(ctx context.Context, ln net.Listener, f Forward) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil //nolint:nilerr // closed on purpose during shutdown
			}
			return fmt.Errorf("mcpgw: accept for %s: %w", f.Name, err)
		}
		select {
		case e.sem <- struct{}{}:
		default:
			e.o.Logger.Warn("egress: at capacity, refusing connection", slog.String("name", f.Name))
			_ = c.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-e.sem }()
			e.relay(ctx, c, f)
		}()
	}
}

func (e *Egress) relay(ctx context.Context, client net.Conn, f Forward) {
	e.active.Add(1)
	defer e.active.Add(-1)
	defer func() { _ = client.Close() }()

	host, port, _ := SplitTarget(f.Target) // validated
	id := newID()
	rule := "mcp:" + e.o.Config.Name + "/" + f.Name
	rec := audit.Record{Event: audit.EventDecision, ID: id, Proto: "tcp", Src: client.RemoteAddr().String(),
		Host: host, Port: port, Rule: rule}

	// The guard runs before the decision is recorded so a refused target is logged as a denial.
	rctx, cancel := context.WithTimeout(ctx, e.o.DialTimeout)
	addrs, err := resolveHost(rctx, e.o.Resolver, host)
	cancel()
	if err != nil {
		rec.Action = audit.ActionDeny
		var be *proxy.BlockedError
		if errors.As(err, &be) {
			rec.Reason = "blocked-address:" + be.Reason
		} else {
			rec.Action, rec.Reason = audit.ActionError, "resolve-failed"
		}
		_ = e.o.Audit.Log(rec)
		e.o.Logger.Warn("egress: refused", slog.String("name", f.Name), slog.Any("err", err))
		return
	}
	rec.Action = audit.ActionAllow
	if err := e.o.Audit.Log(rec); err != nil {
		e.o.Logger.Error("egress: audit write failed, refusing connection", slog.Any("err", err))
		return
	}
	start := time.Now()
	dctx, dcancel := context.WithTimeout(ctx, e.o.DialTimeout)
	up, _, err := proxy.DialAddrs(dctx, e.dialIP, addrs, port)
	dcancel()
	var upBytes, downBytes atomic.Int64
	if err == nil {
		done := make(chan struct{}, 2)
		pipe := func(dst, src net.Conn, n *atomic.Int64) {
			c, _ := io.Copy(dst, src)
			n.Add(c)
			if cw, ok := dst.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
			done <- struct{}{}
		}
		go pipe(up, client, &upBytes)
		go pipe(client, up, &downBytes)
		// Wait for both directions; on shutdown, close both ends so the copies return.
		stop := ctx.Done()
		for remaining := 2; remaining > 0; {
			select {
			case <-done:
				remaining--
			case <-stop:
				_ = up.Close()
				_ = client.Close()
				stop = nil
			}
		}
		_ = up.Close()
	}
	cl := audit.Record{Event: audit.EventClose, ID: id, Proto: "tcp", Host: host, Port: port, Rule: rule,
		BytesUp: audit.Int64(upBytes.Load()), BytesDown: audit.Int64(downBytes.Load()),
		DurationMS: audit.Int64(time.Since(start).Milliseconds())}
	if err != nil {
		cl.Action, cl.Reason = audit.ActionError, "dial-failed"
		e.o.Logger.Warn("egress: target unavailable", slog.String("name", f.Name), slog.Any("err", err))
	}
	_ = e.o.Audit.Log(cl)
}
