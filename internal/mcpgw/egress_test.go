package mcpgw

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/middle-systems/kennel/internal/audit"
)

type recSink struct {
	mu   sync.Mutex
	recs []audit.Record
}

func (s *recSink) Log(r audit.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recs = append(s.recs, r)
	return nil
}

func (s *recSink) all() []audit.Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]audit.Record(nil), s.recs...)
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().(*net.TCPAddr).Port
}

// echoServer accepts connections and echoes what it reads.
func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

type egressHarness struct {
	eg     *Egress
	sink   *recSink
	dialed atomic.Int64
	port   int
	cancel context.CancelFunc
	done   chan error
}

// startEgress runs an egress whose "server network" address is 127.0.0.1 and whose "egress
// bridge" address is 127.0.0.2. dialTo, if set, redirects every vetted dial there.
func startEgress(t *testing.T, target string, resolve []netip.Addr, dialTo string) *egressHarness {
	t.Helper()
	h := &egressHarness{sink: &recSink{}, port: freePort(t)}
	cfg := &EgressConfig{Version: 1, Name: "printer", Forwards: []Forward{{Name: "moonraker", Listen: h.port, Target: target}}}
	eg, err := NewEgress(EgressOptions{Config: cfg, Audit: h.sink, Resolver: fakeResolver{resolve}, DialTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	eg.lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "moonraker" {
			return nil, errors.New("unexpected lookup " + host)
		}
		return addrs("127.0.0.1"), nil
	}
	eg.localAddrs = func() ([]netip.Addr, error) { return addrs("127.0.0.1", "127.0.0.2"), nil }
	real := eg.dialIP
	eg.dialIP = func(ctx context.Context, n, a string) (net.Conn, error) {
		h.dialed.Add(1)
		if dialTo == "" {
			return real(ctx, n, a)
		}
		var d net.Dialer
		return d.DialContext(ctx, n, dialTo)
	}
	h.eg = eg
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel, h.done = cancel, make(chan error, 1)
	go func() { h.done <- eg.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-h.done:
			if err != nil {
				t.Errorf("Run: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("egress did not shut down")
		}
	})
	waitFor(t, eg.Ready)
	return h
}

func (h *egressHarness) addr(host string) string {
	return net.JoinHostPort(host, itoa(h.port))
}

func TestEgressForwardsToDeclaredTarget(t *testing.T) {
	echo := echoServer(t)
	h := startEgress(t, "192.168.1.245:7125", nil, echo)
	c, err := net.Dial("tcp", h.addr("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c, "ping")
	_ = c.(*net.TCPConn).CloseWrite()
	b, _ := io.ReadAll(c)
	_ = c.Close()
	if string(b) != "ping" {
		t.Fatalf("got %q", b)
	}
	waitFor(t, func() bool { return len(h.sink.all()) == 2 })
	recs := h.sink.all()
	d, cl := recs[0], recs[1]
	if d.Event != audit.EventDecision || d.Action != audit.ActionAllow || d.Host != "192.168.1.245" || d.Port != 7125 || d.Rule != "mcp:printer/moonraker" {
		t.Errorf("decision %+v", d)
	}
	if cl.Event != audit.EventClose || cl.ID != d.ID || *cl.BytesUp != 4 || *cl.BytesDown != 4 {
		t.Errorf("close %+v", cl)
	}
}

// Listeners are bound to the server-network address only: the same port on the container's
// other (egress bridge) address must not accept connections.
func TestEgressNotReachableFromOtherInterfaces(t *testing.T) {
	h := startEgress(t, "192.168.1.245:7125", nil, echoServer(t))
	c, err := net.DialTimeout("tcp", h.addr("127.0.0.2"), time.Second)
	if err == nil {
		_ = c.Close()
		t.Fatal("egress forward accepted a connection on a non-server-network address")
	}
}

func TestEgressBindFailsWithoutServerNetworkAddress(t *testing.T) {
	cfg := &EgressConfig{Version: 1, Name: "printer", Forwards: []Forward{{Name: "moonraker", Listen: freePort(t), Target: "192.168.1.245:7125"}}}
	eg, err := NewEgress(EgressOptions{Config: cfg, Audit: &recSink{}})
	if err != nil {
		t.Fatal(err)
	}
	eg.lookup = func(context.Context, string) ([]netip.Addr, error) { return addrs("10.9.9.9"), nil }
	eg.localAddrs = func() ([]netip.Addr, error) { return addrs("127.0.0.1", "172.18.0.3"), nil }
	eg.bindWait = 300 * time.Millisecond
	err = eg.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "does not resolve to an address of this container") {
		t.Fatalf("err = %v", err)
	}
}

func TestEgressGuardRefusesHardBlockedTargets(t *testing.T) {
	cases := []struct {
		target  string
		resolve []netip.Addr
		reason  string
	}{
		{"169.254.169.254:80", nil, "blocked-address:cloud-metadata"},
		{"127.0.0.1:22", nil, "blocked-address:loopback"},
		{"printer.lan:7125", addrs("192.168.1.245", "127.0.0.1"), "blocked-address:loopback"},
		{"printer.lan:7125", addrs("0.0.0.0"), "blocked-address:unspecified"},
	}
	for _, tc := range cases {
		t.Run(tc.target, func(t *testing.T) {
			h := startEgress(t, tc.target, tc.resolve, "")
			c, err := net.Dial("tcp", h.addr("127.0.0.1"))
			if err != nil {
				t.Fatal(err)
			}
			_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, _ := c.Read(make([]byte, 1))
			_ = c.Close()
			if n != 0 {
				t.Fatal("refused connection returned data")
			}
			waitFor(t, func() bool { return len(h.sink.all()) == 1 })
			r := h.sink.all()[0]
			if r.Action != audit.ActionDeny || r.Reason != tc.reason {
				t.Fatalf("record %+v", r)
			}
			if h.dialed.Load() != 0 {
				t.Fatal("a hard-blocked target reached the dialer")
			}
		})
	}
}

// Private LAN targets are permitted (they were declared), but the real dialer still refuses a
// hard-blocked literal if one ever reaches it.
func TestEgressRealDialerStillGuards(t *testing.T) {
	d := (&Egress{}).dialIP
	if d != nil {
		t.Fatal("zero Egress must not carry a dialer")
	}
	eg, err := NewEgress(EgressOptions{Config: &EgressConfig{Version: 1, Name: "p", Forwards: []Forward{{Name: "x", Listen: 1, Target: "10.0.0.1:1"}}}, Audit: &recSink{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eg.dialIP(context.Background(), "tcp", "169.254.169.254:80"); err == nil || !strings.Contains(err.Error(), "cloud-metadata") {
		t.Fatalf("err = %v", err)
	}
}
