package config

import (
	"fmt"
	"regexp"
	"strings"
)

// pushTokenEnv are variables git hosting tools read a token from: a secret delivered as one of them
// lets the agent push (decisions/0016).
var pushTokenEnv = map[string]bool{
	"GH_TOKEN": true, "GITHUB_TOKEN": true, "GH_ENTERPRISE_TOKEN": true, "GITHUB_ENTERPRISE_TOKEN": true,
	"GITLAB_TOKEN": true, "GL_TOKEN": true, "GITLAB_PRIVATE_TOKEN": true, "BITBUCKET_TOKEN": true,
	"GITEA_TOKEN": true, "FORGEJO_TOKEN": true, "GIT_TOKEN": true, "GIT_PASSWORD": true,
}

// pushTokenName catches the same credential delivered as a file only (no env).
var pushTokenName = regexp.MustCompile(`(^|_)(gh|github|gitlab|gl|bitbucket|gitea|forgejo|git)_?(token|pat|password)($|_)`)

// PushCredentialWarnings lists secrets that look like a git hosting credential. Pushing happens on
// the person's own machine, so none belongs in the sandbox (decisions/0016). A warning, not an error:
// a read-only token for cloning private dependencies is a legitimate use.
func (c *Config) PushCredentialWarnings() []string {
	var out []string
	for _, s := range c.Secrets {
		if pushTokenEnv[s.Env] || pushTokenName.MatchString(strings.ToLower(s.Name)) {
			out = append(out, fmt.Sprintf("secret %q looks like a git hosting token: kennel's way is that the agent commits and you push from your machine (`kennel fetch --apply`, then `git push`), so no push credential is in the sandbox (decisions/0016). If it is a read-only token for private dependencies, scope it that way", s.Name))
		}
	}
	return out
}
