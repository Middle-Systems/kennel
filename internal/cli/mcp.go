package cli

import (
	"context"
	"log/slog"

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

// newMCPSecretsCmd stages an MCP server's secrets for its own uid (ADR 0011), then stays idle so
// compose treats it as a healthy service. Hidden: the generated compose file starts it.
func newMCPSecretsCmd(g *globalFlags) *cobra.Command {
	var o mcpgw.StageOptions
	cmd := &cobra.Command{
		Use:    "mcp-secrets",
		Short:  "Copy an MCP server's secrets into its volume, owned by its uid (used inside its container)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			names, err := mcpgw.StageSecrets(o)
			if err != nil {
				return err
			}
			lg, err := newLogger(cmd, "info", "json", g.Verbose)
			if err != nil {
				return err
			}
			lg.Info("mcp-secrets: staged", slog.Any("files", names), slog.Int("uid", o.UID), slog.Int("gid", o.GID))
			mcpgw.HoldStaged(cmd.Context())
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&o.From, "from", "/in", "directory of mounted secret files (read-only)")
	f.StringVar(&o.To, "to", "/out", "the volume the server mounts at /run/secrets")
	f.IntVar(&o.UID, "uid", 0, "uid of the container that reads the secrets")
	f.IntVar(&o.GID, "gid", 0, "gid of the container that reads the secrets")

	var to string
	var uid, gid int
	hc := &cobra.Command{
		Use:   "healthcheck",
		Short: "Exit 0 once the secrets are staged for the reader",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return mcpgw.CheckStaged(to, uid, gid)
		},
	}
	hc.Flags().StringVar(&to, "to", "/out", "the staged directory")
	hc.Flags().IntVar(&uid, "uid", 0, "expected owner uid")
	hc.Flags().IntVar(&gid, "gid", 0, "expected owner gid")
	cmd.AddCommand(hc)
	return cmd
}
