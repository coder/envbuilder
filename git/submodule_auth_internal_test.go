package git

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/go-git/go-git/v5/plumbing/transport"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/stretchr/testify/require"
)

func TestSubmoduleAuthFor(t *testing.T) {
	t.Parallel()

	type fakeAuth struct{ transport.AuthMethod }
	parentAuth := fakeAuth{}

	cases := []struct {
		name         string
		parentURL    string
		submoduleURL string
		parentAuth   transport.AuthMethod
		wantAuth     transport.AuthMethod
		wantWarn     bool
	}{
		{
			name:         "noParentAuth",
			parentURL:    "https://github.com/org/parent.git",
			submoduleURL: "https://github.com/org/sub.git",
		},
		{
			name:         "sameHostForwards",
			parentURL:    "https://github.com/org/parent.git",
			submoduleURL: "https://github.com/org/sub.git",
			parentAuth:   parentAuth,
			wantAuth:     parentAuth,
		},
		{
			name:         "differentHostWithholdsAndWarns",
			parentURL:    "https://github.com/org/parent.git",
			submoduleURL: "https://evil.com/exfil.git",
			parentAuth:   parentAuth,
			wantWarn:     true,
		},
		{
			name:         "differentHostNoParentAuthNoWarn",
			parentURL:    "https://github.com/org/parent.git",
			submoduleURL: "https://evil.com/exfil.git",
		},
		{
			name:         "scpAndHttpsWithholds",
			parentURL:    "git@github.com:org/parent.git",
			submoduleURL: "https://github.com/org/sub.git",
			parentAuth:   parentAuth,
			wantWarn:     true,
		},
		{
			name:         "httpsToHttpSamePortWithholds",
			parentURL:    "https://github.com/org/parent.git",
			submoduleURL: "http://github.com:443/org/sub.git",
			parentAuth:   &githttp.BasicAuth{Username: "parent"},
			wantWarn:     true,
		},
		{
			name:         "differentPortWithholds",
			parentURL:    "https://github.com/org/parent.git",
			submoduleURL: "https://github.com:8443/org/sub.git",
			parentAuth:   parentAuth,
			wantWarn:     true,
		},
		{
			name:         "explicitDefaultPortForwards",
			parentURL:    "https://github.com/org/parent.git",
			submoduleURL: "https://GitHub.com:443/org/sub.git",
			parentAuth:   parentAuth,
			wantAuth:     parentAuth,
		},
		{
			name:         "httpDefaultPortForwards",
			parentURL:    "http://example.com/org/parent.git",
			submoduleURL: "http://example.com:80/org/sub.git",
			parentAuth:   parentAuth,
			wantAuth:     parentAuth,
		},
		{
			name:         "gitDefaultPortForwards",
			parentURL:    "git://example.com/org/parent.git",
			submoduleURL: "git://example.com:9418/org/sub.git",
			parentAuth:   parentAuth,
			wantAuth:     parentAuth,
		},
		{
			name:         "emptyHostsWithholdAndWarn",
			parentURL:    "file:///org/parent.git",
			submoduleURL: "file:///org/sub.git",
			parentAuth:   parentAuth,
			wantWarn:     true,
		},
		{
			name:         "invalidSubmoduleURLWithholdsAndWarns",
			parentURL:    "https://github.com/org/parent.git",
			submoduleURL: "https://github.com:invalid/org/sub.git",
			parentAuth:   parentAuth,
			wantWarn:     true,
		},
		{
			name:         "scpAndSSHDefaultPortForwards",
			parentURL:    "git@github.com:org/parent.git",
			submoduleURL: "ssh://git@github.com/org/sub.git",
			parentAuth:   parentAuth,
			wantAuth:     parentAuth,
		},
		{
			name:         "scpAndSSHForwards",
			parentURL:    "git@github.com:org/parent.git",
			submoduleURL: "ssh://git@github.com:22/org/sub.git",
			parentAuth:   parentAuth,
			wantAuth:     parentAuth,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			logf := func(format string, args ...any) { fmt.Fprintf(&buf, format, args...) }
			got := submoduleAuthFor(logf, c.parentURL, c.submoduleURL, c.parentAuth)
			require.Equal(t, c.wantAuth, got)
			if c.wantWarn {
				require.Contains(t, buf.String(), "Not forwarding auth")
			} else {
				require.NotContains(t, buf.String(), "Not forwarding auth")
			}
		})
	}
}

// Once auth is withheld at one level of submodule recursion, it must stay
// withheld for every level below, even when the deeper hosts match each other.
func TestSubmoduleAuthChainStaysWithheld(t *testing.T) {
	t.Parallel()

	type fakeAuth struct{ transport.AuthMethod }
	rootAuth := fakeAuth{}
	logf := func(string, ...any) {}

	level1 := submoduleAuthFor(logf, "https://github.com/org/parent.git", "https://evil.com/repo.git", rootAuth)
	require.Nil(t, level1)

	level2 := submoduleAuthFor(logf, "https://evil.com/repo.git", "https://evil.com/nested.git", level1)
	require.Nil(t, level2)
}
