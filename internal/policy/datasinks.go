package policy

import "strings"

// dataSinkHosts are hosts whose purpose is to receive data from anyone with an account: forges,
// paste and file-drop sites, webhook catchers and chat webhooks, cloud storage APIs. An allow rule
// for one lets the agent send data out of the sandbox, and needs no credential of yours: a prompt
// injection can hand the agent the attacker's own token. Package registries are the same in
// principle (`npm publish`) but are left out, because every project needs one and a warning that
// always fires is a warning nobody reads (ADR 0015). Curated and incomplete, like userContentSuffixes.
var dataSinkHosts = []string{
	// Forges
	"github.com", "api.github.com", "uploads.github.com", "gist.github.com", "gitlab.com", "bitbucket.org",
	"api.bitbucket.org", "codeberg.org", "huggingface.co",
	// Paste and file drops
	"pastebin.com", "paste.ee", "hastebin.com", "dpaste.org", "dpaste.com", "termbin.com", "ix.io", "0x0.st",
	"transfer.sh", "file.io", "tmpfiles.org", "catbox.moe", "litterbox.catbox.moe", "gofile.io", "wetransfer.com",
	// Webhook catchers and chat webhooks
	"webhook.site", "requestbin.com", "hooks.slack.com", "discord.com", "discordapp.com", "api.telegram.org",
	"hooks.zapier.com",
	// Cloud storage APIs
	"www.googleapis.com", "drive.google.com", "docs.google.com", "content.dropboxapi.com", "api.dropboxapi.com",
	"dropbox.com", "graph.microsoft.com", "onedrive.live.com",
}

// dataSink reports the listed host a rule would reach: an exact rule only when it names a listed host
// (a forge's other subdomains, such as codeload.github.com, are separate services), a wildcard when
// it could match one.
func dataSink(pat Pattern) (string, bool) {
	for _, s := range dataSinkHosts {
		if pat.Kind == Exact && pat.Base == s ||
			pat.Kind != Exact && (pat.Base == s || strings.HasSuffix(s, "."+pat.Base) || strings.HasSuffix(pat.Base, "."+s)) {
			return s, true
		}
	}
	return "", false
}
