package sandbox

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/middle-systems/kennel/internal/compose"
)

// AuditDir is where every kennel container writes its audit log: a Docker volume owned by
// kennel's uid, never a directory on the host (ADR 0012).
const AuditDir = "/var/log/kennel"

// ErrNoAuditContainer means the service's container does not exist (the sandbox never ran, or was
// taken down), so there is no log to read yet.
var ErrNoAuditContainer = errors.New("no container to read the audit log from")

// AuditSnapshot copies a service's audit log out of its container (`docker compose cp`, which
// works whether the container is running or stopped) into a temporary directory, so the host-side
// readers (internal/auditlog) can work on ordinary files. Call cleanup when done.
func AuditSnapshot(ctx context.Context, e Env, p *compose.Project, service string) (dir string, cleanup func(), err error) {
	tmp, err := os.MkdirTemp("", "kennel-audit-*")
	if err != nil {
		return "", nil, err
	}
	cleanup = func() { _ = os.RemoveAll(tmp) }
	if _, err := p.Output(ctx, e.Runner, "cp", service+":"+AuditDir+"/.", tmp); err != nil {
		cleanup()
		msg := Brief(err)
		if strings.Contains(msg, "No such container") || strings.Contains(msg, "no container found") || strings.Contains(msg, "not found") {
			return "", nil, fmt.Errorf("%w: %s", ErrNoAuditContainer, service)
		}
		return "", nil, fmt.Errorf("could not copy the audit log out of %s: %s", service, msg)
	}
	return tmp, cleanup, nil
}

// AuditFollow streams new lines of a service's audit log until ctx ends, by running
// `kennel audit-follow` inside the (running) container.
func AuditFollow(ctx context.Context, e Env, p *compose.Project, service string, emit func(line []byte)) error {
	pr, pw := io.Pipe()
	var stderr strings.Builder
	done := make(chan error, 1)
	go func() {
		code, err := p.Exec(ctx, compose.Streams{Out: pw, Err: &stderr}, service, false, "/kennel", "audit-follow", "--dir", AuditDir)
		if err == nil && code != 0 && ctx.Err() == nil {
			err = fmt.Errorf("following the audit log in %s failed (exit %d): %s\n  next: is the sandbox running? (`kennel status`)", service, code, strings.TrimSpace(stderr.String()))
		}
		_ = pw.CloseWithError(err)
		done <- err
	}()
	sc := bufio.NewScanner(pr)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		emit(sc.Bytes())
	}
	_ = pr.Close()
	err := <-done
	select {
	case <-ctx.Done():
		return nil // the user stopped following (Ctrl-C): docker exiting then is expected
	default:
		return err
	}
}
