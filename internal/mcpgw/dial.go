package mcpgw

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/middle-systems/kennel/internal/proxy"
)

// allowPrivate is always true here: an MCP upstream is a container on a private Docker network
// (mode A) or a declared LAN host (mode B), and an egress target is declared by the operator.
// Loopback, unspecified, metadata, multicast, documentation and reserved ranges stay refused by
// the guard whatever the configuration says (internal/proxy.Classify).
const allowPrivate = true

// DefaultDialTimeout bounds connecting to an upstream or egress target.
const DefaultDialTimeout = 10 * time.Second

// resolveHost vets every address host resolves to. IP literals are classified directly: the
// shared resolver looks dotted names up fully qualified, which an IP literal is not.
func resolveHost(ctx context.Context, r proxy.Resolver, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.WithZone("").Unmap()
		if v := proxy.Classify(a); v.Blocked(allowPrivate) {
			return nil, &proxy.BlockedError{Host: host, Addr: a, Reason: v.Reason}
		}
		return []netip.Addr{a}, nil
	}
	return proxy.Resolve(ctx, r, host, allowPrivate)
}

// dialTarget resolves host, vets the addresses and connects to the first that answers. dialIP is
// proxy.NewDialFunc(true) in production, which re-checks the final address in the kernel's
// connect path.
func dialTarget(ctx context.Context, r proxy.Resolver, dialIP proxy.DialFunc, host string, port int, timeout time.Duration) (net.Conn, netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addrs, err := resolveHost(ctx, r, host)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	return proxy.DialAddrs(ctx, dialIP, addrs, port)
}
