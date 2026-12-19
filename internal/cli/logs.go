package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/middle-systems/kennel/internal/audit"
	"github.com/middle-systems/kennel/internal/auditlog"
	"github.com/middle-systems/kennel/internal/compose"
	"github.com/middle-systems/kennel/internal/sandbox"
)

func newLogsCmd(g *globalFlags) *cobra.Command {
	var follow, denied, egress bool
	var since, mcp string
	cmd := &cobra.Command{
		Use:   "logs",
		Short: "Read the gateway's (or an MCP server's) audit log",
		Long: "Shows every decision the gateway made (allowed, denied, closed). The logs live in Docker volumes\n" +
			"owned by kennel's uid (ADR 0012) and are read through the containers, which works while they are\n" +
			"stopped too. With --denied, groups the refused destinations by host with counts and the command\n" +
			"that would allow each one (or why no rule can). --mcp NAME shows that MCP server's proxy log\n" +
			"(every JSON-RPC call); add --egress for its egress forwarder's connections.",
		Example: "  kennel logs --denied --since 1h\n  kennel logs -f\n  kennel logs --mcp printer --denied\n  kennel logs --json | jq 'select(.action==\"deny\")'",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if egress && mcp == "" {
				return fmt.Errorf("--egress needs --mcp NAME (the server whose egress forwarder to read)")
			}
			p, err := compose.Open(g.ProjectDir, globalConfigDir())
			if err != nil {
				return err
			}
			if mcp != "" && !contains(p.Cfg.MCPNames(), mcp) {
				return fmt.Errorf("no MCP server named %q is declared (mcp.servers in .kennel/config.yaml: %v)", mcp, p.Cfg.MCPNames())
			}
			service := compose.GatewayService
			switch {
			case mcp != "" && egress:
				service = "mcpegress-" + mcp
			case mcp != "":
				service = "mcpproxy-" + mcp
			}
			from, err := auditlog.ParseSince(since, time.Now())
			if err != nil {
				return err
			}
			f := auditlog.Filter{Since: from, DeniedOnly: denied}
			out := cmd.OutOrStdout()
			e := hostEnv(cmd, true)
			mcpRecords := mcp != "" && !egress

			if follow {
				enc := json.NewEncoder(out)
				return sandbox.AuditFollow(cmd.Context(), e, p, service, func(line []byte) {
					if mcpRecords {
						printMCPLine(out, line, f, g.JSON)
						return
					}
					var r audit.Record
					if json.Unmarshal(line, &r) != nil || r.Event == "" || !f.Match(r) {
						return
					}
					if g.JSON {
						_ = enc.Encode(r)
						return
					}
					writef(out, "%s\n", auditlog.Line(r))
				})
			}

			dir, cleanup, err := sandbox.AuditSnapshot(cmd.Context(), e, p, service)
			if errors.Is(err, sandbox.ErrNoAuditContainer) {
				writef(cmd.ErrOrStderr(), "no audit log yet: %s has not been started (run `kennel up`)\n", service)
				return nil
			}
			if err != nil {
				return err
			}
			defer cleanup()
			if mcpRecords {
				return printMCPLog(cmd, dir, f, g.JSON)
			}
			recs, skipped, err := auditlog.Read(dir, f)
			if err != nil {
				return fmt.Errorf("cannot read the audit log of %s: %w", service, err)
			}
			if skipped > 0 {
				writef(cmd.ErrOrStderr(), "note: %d line(s) in the audit log were not valid records and were skipped\n", skipped)
			}
			if denied {
				groups := auditlog.GroupDenied(recs)
				if g.JSON {
					if groups == nil {
						groups = []auditlog.Denied{}
					}
					return writeJSON(out, groups)
				}
				printDenied(cmd, groups, since)
				return nil
			}
			if g.JSON {
				enc := json.NewEncoder(out)
				for _, r := range recs {
					if err := enc.Encode(r); err != nil {
						return err
					}
				}
				return nil
			}
			for _, r := range recs {
				writef(out, "%s\n", auditlog.Line(r))
			}
			if len(recs) == 0 {
				writef(cmd.ErrOrStderr(), "no matching records\n")
			}
			return nil
		},
	}
	cmd.Flags().BoolVarP(&follow, "follow", "f", false, "keep printing new records as they arrive")
	cmd.Flags().BoolVar(&denied, "denied", false, "only refused connections (or MCP calls), grouped by host for the gateway")
	cmd.Flags().StringVar(&since, "since", "", "only records newer than this (30m, 2h, 1d)")
	cmd.Flags().StringVar(&mcp, "mcp", "", "show this MCP server's proxy log instead of the gateway's")
	cmd.Flags().BoolVar(&egress, "egress", false, "with --mcp: show the server's egress forwarder log")
	return cmd
}

// mcpRecord is the part of an MCP proxy audit line the text view shows (internal/mcpgw.Record).
type mcpRecord struct {
	TS     time.Time `json:"ts"`
	Phase  string    `json:"phase"`
	Method string    `json:"method"`
	Tool   string    `json:"tool"`
	Action string    `json:"action"`
	Reason string    `json:"reason"`
	Status int       `json:"status"`
	HTTP   string    `json:"http_method"`
	Path   string    `json:"path"`
}

func (r mcpRecord) match(f auditlog.Filter) bool {
	if !f.Since.IsZero() && r.TS.Before(f.Since) {
		return false
	}
	return !f.DeniedOnly || r.Action == audit.ActionDeny
}

// printMCPLine prints one MCP proxy record: as it is with --json, or as a short line.
func printMCPLine(w io.Writer, line []byte, f auditlog.Filter, asJSON bool) bool {
	var r mcpRecord
	if json.Unmarshal(line, &r) != nil || r.TS.IsZero() || !r.match(f) {
		return false
	}
	if asJSON {
		writef(w, "%s\n", bytes.TrimSpace(line))
		return true
	}
	what := r.Method
	if what == "" {
		what = r.HTTP
		if r.Path != "" {
			what += " " + r.Path // a declared route (an upload)
		}
	}
	if r.Tool != "" {
		what += " " + r.Tool
	}
	line2 := fmt.Sprintf("%s  %-7s %-6s %s", r.TS.Local().Format("15:04:05"), r.Phase, r.Action, what)
	if r.Status != 0 {
		line2 += fmt.Sprintf("  [%d]", r.Status)
	}
	if r.Reason != "" {
		line2 += "  (" + r.Reason + ")"
	}
	writef(w, "%s\n", line2)
	return true
}

// printMCPLog prints an MCP proxy's log from a snapshot, oldest rotation first.
func printMCPLog(cmd *cobra.Command, dir string, f auditlog.Filter, asJSON bool) error {
	files, err := auditlog.Files(dir)
	if err != nil {
		return err
	}
	n := 0
	for _, p := range files {
		b, err := os.ReadFile(filepath.Clean(p))
		if err != nil {
			return err
		}
		for _, line := range bytes.Split(b, []byte("\n")) {
			if len(line) > 0 && printMCPLine(cmd.OutOrStdout(), line, f, asJSON) {
				n++
			}
		}
	}
	if n == 0 {
		writef(cmd.ErrOrStderr(), "no matching records\n")
	}
	return nil
}

func printDenied(cmd *cobra.Command, groups []auditlog.Denied, since string) {
	w := cmd.OutOrStdout()
	if len(groups) == 0 {
		writef(w, "nothing was denied%s.\n", sinceText(since))
		return
	}
	writef(w, "denied%s: %d destination(s)\n\n", sinceText(since), len(groups))
	for _, d := range groups {
		writef(w, "%5d  %s:%d   %s   last %s\n", d.Count, d.Host, d.Port, d.Reason, d.LastSeen.Local().Format("15:04:05"))
		switch {
		case d.Suggest != "":
			writef(w, "       -> %s\n", d.Suggest)
		case d.Why != "":
			writef(w, "       (no rule can fix this: %s)\n", d.Why)
		}
	}
}

func sinceText(since string) string {
	if since == "" {
		return ""
	}
	return " in the last " + since
}
