package cli

import (
	"context"

	"github.com/spf13/cobra"

	"github.com/middle-systems/kennel/internal/mcpgw"
)

// newMCPProxyCmd is the process in each MCP server's proxy container: the only thing on the
// sandbox network that reaches that server. Hidden: the generated compose file starts it.
func newMCPProxyCmd(g *globalFlags) *cobra.Command {
	return newMCPCmd(g, "mcp-proxy", "Run an MCP proxy pinned to one upstream (used inside its container)", mcpgw.RunProxy)
}

// newMCPEgressCmd is the process in an MCP server's egress container: fixed TCP forwards to the
// server's declared targets. Hidden: the generated compose file starts it.
func newMCPEgressCmd(g *globalFlags) *cobra.Command {
	return newMCPCmd(g, "mcp-egress", "Run an MCP server's declared egress forwards (used inside its container)", mcpgw.RunEgress)
}

func newMCPCmd(g *globalFlags, use, short string, run func(context.Context, mcpgw.RunOptions) error) *cobra.Command {
	var (
		o      mcpgw.RunOptions
		maxMB  int64
		level  string
		logFmt string
		hcAddr string
	)
	cmd := &cobra.Command{
		Use:    use,
		Short:  short,
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lg, err := newLogger(cmd, level, logFmt, g.Verbose)
			if err != nil {
				return err
			}
			o.Logger = lg
			o.AuditMaxSize = maxMB << 20
			return run(cmd.Context(), o)
		},
	}
	f := cmd.Flags()
	f.StringVar(&o.ConfigPath, "config", "", "config file (JSON, written by `kennel prepare`)")
	f.StringVar(&o.AuditDir, "audit-dir", "", "directory for the audit log")
	f.StringVar(&o.Admin, "admin", mcpgw.DefaultAdmin, "health listen address (must be loopback)")
	f.Int64Var(&maxMB, "audit-max-size-mb", 50, "rotate the audit log after this many MiB")
	f.IntVar(&o.AuditMaxFiles, "audit-max-files", 5, "rotated audit files to keep")
	f.DurationVar(&o.ShutdownGrace, "shutdown-grace", mcpgw.DefaultShutdownGrace, "how long to let requests drain on shutdown")
	f.StringVar(&level, "log-level", "info", "log level: debug, info, warn, error")
	f.StringVar(&logFmt, "log-format", "json", "log format: json or text")

	hc := &cobra.Command{
		Use:   "healthcheck",
		Short: "Exit 0 if the local process reports healthy (for Docker HEALTHCHECK)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return mcpgw.Healthcheck(cmd.Context(), hcAddr)
		},
	}
	hc.Flags().StringVar(&hcAddr, "admin", mcpgw.DefaultAdmin, "admin address of the process to check")
	cmd.AddCommand(hc)
	return cmd
}
