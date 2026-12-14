package cli

import (
	"bufio"

	"github.com/spf13/cobra"

	"github.com/middle-systems/kennel/internal/auditlog"
)

// newAuditFollowCmd runs inside a kennel container and prints each new line of its audit log as it
// is written. The logs live in Docker volumes owned by kennel's uid (ADR 0012), so the host reads
// them through the container: `kennel logs -f` runs this with `docker compose exec`.
func newAuditFollowCmd() *cobra.Command {
	var dir string
	cmd := &cobra.Command{
		Use:    "audit-follow",
		Short:  "Print new audit log lines as they are written (used inside kennel's containers)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			w := bufio.NewWriter(cmd.OutOrStdout())
			return auditlog.FollowLines(cmd.Context(), dir, func(line []byte) {
				_, _ = w.Write(line)
				_ = w.WriteByte('\n')
				_ = w.Flush() // one line at a time: the reader is waiting for it
			}, 0)
		},
	}
	cmd.Flags().StringVar(&dir, "dir", "/var/log/kennel", "audit directory inside the container")
	return cmd
}
