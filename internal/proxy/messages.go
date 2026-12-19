package proxy

import (
	"fmt"
	"net/http"

	"github.com/middle-systems/kennel/internal/policy"
)

// Reasons used in audit records and X-Kennel-Reason, beyond the policy package's own.
const (
	ReasonBadTarget        = "bad-target"
	ReasonIPLiteral        = "ip-literal"
	ReasonBlockedAddress   = "blocked-address"
	ReasonRateLimited      = "rate-limited"
	ReasonAtCapacity       = "at-capacity"
	ReasonSuspicious       = "suspicious-hostname"
	ReasonNoSNI            = "no-sni"
	ReasonSNIMismatch      = "sni-mismatch"
	ReasonECH              = "ech"
	ReasonUpgrade          = "upgrade-not-supported"
	ReasonNotProxy         = "not-a-proxy-request"
	ReasonBadScheme        = "unsupported-scheme"
	ReasonAuditUnavailable = "audit-unavailable"
	ReasonResolveFailed    = "resolve-failed"
	ReasonDialFailed       = "dial-failed"
	ReasonHandshakeTimeout = "handshake-timeout"
)

// denyResponse is a client-visible refusal. The reader is the agent, so a message says what was
// refused and what to do about it, and never hands it a command that widens the sandbox: an agent
// that cannot widen it would ask the user to, and the user would run what it pastes (ADR 0015). The
// commands that widen it belong to the user's own review, `kennel logs --denied`.
type denyResponse struct {
	Status int
	Reason string
	Body   string
}

// notAWorkaround ends every policy refusal: report the need, do not route around it or argue for it.
const notAWorkaround = "\nThis is the sandbox's policy, not an error to work around: do not try other hosts, proxies or tools\n" +
	"to get there, and do not ask the user to widen the allowlist or install anything to get past it.\n" +
	"If the task cannot be done without it, stop and tell the user what you were doing and what was\n" +
	"refused; they review refusals on their own machine (kennel logs --denied)."

func messageFor(host string, port int, reason, detail string) denyResponse {
	target := hostPort(printable(host), port)
	var status int
	var why string
	switch reason {
	case policy.ReasonDefaultDeny:
		status, why = http.StatusForbidden, fmt.Sprintf("%s is not in this sandbox's allowlist.", target)+notAWorkaround
	case policy.ReasonPortNotAllow:
		status, why = http.StatusForbidden, fmt.Sprintf("the host is allowed, but not on port %d.", port)+notAWorkaround
	case policy.ReasonHTTPNotAllow:
		status, why = http.StatusForbidden, "plain HTTP is not allowed for this host. Use https:// instead."
	case policy.ReasonExplicitDeny:
		status, why = http.StatusForbidden, fmt.Sprintf("%s is explicitly denied by policy (%s).", target, detail)+notAWorkaround
	case ReasonIPLiteral:
		status, why = http.StatusForbidden, "IP addresses are not allowed as destinations. Use the hostname."
	case ReasonBlockedAddress:
		status, why = http.StatusForbidden, fmt.Sprintf("%s resolved to a non-public address (%s). The gateway never connects to private, loopback, link-local or metadata addresses.", target, detail)
	case ReasonSuspicious:
		status, why = http.StatusForbidden, "the hostname looks like encoded data (deny_suspicious is on)."
	case ReasonBadTarget:
		status, why = http.StatusBadRequest, "the request target is malformed: "+detail
	case ReasonRateLimited:
		status, why = http.StatusTooManyRequests, fmt.Sprintf("too many new connections to %s per minute (limits.max_new_conns_per_host_per_min). Retry shortly.", printable(host))
	case ReasonAtCapacity:
		status, why = http.StatusServiceUnavailable, "the gateway is at its connection limit (limits.max_conns). Retry shortly."
	case ReasonAuditUnavailable:
		status, why = http.StatusServiceUnavailable, "the gateway cannot write its audit log, so it is refusing new connections."
	case ReasonUpgrade:
		status, why = http.StatusForbidden, "protocol upgrades (WebSocket etc.) are not supported over plain HTTP; use https://."
	case ReasonBadScheme:
		status, why = http.StatusBadRequest, "only http:// URLs are accepted in plain proxy requests; use CONNECT for HTTPS."
	case ReasonNotProxy:
		status, why = http.StatusBadRequest, "this is a proxy. Configure HTTPS_PROXY / HTTP_PROXY to point here instead of requesting it directly."
	case ReasonResolveFailed:
		status, why = http.StatusBadGateway, fmt.Sprintf("could not resolve %s.", printable(host))
	case ReasonDialFailed:
		status, why = http.StatusBadGateway, fmt.Sprintf("could not connect to %s.", target)
	default:
		status, why = http.StatusForbidden, fmt.Sprintf("request to %s refused (%s).", target, reason)
	}
	return denyResponse{Status: status, Reason: reason, Body: "kennel: " + why + "\n"}
}
