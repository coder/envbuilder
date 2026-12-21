package git_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/coder/envbuilder/git"
	"github.com/coder/envbuilder/options"
	"github.com/coder/envbuilder/testutil/gittest"
	"github.com/coder/envbuilder/testutil/mwtest"

	"github.com/go-git/go-billy/v5"
	"github.com/go-git/go-billy/v5/memfs"
	"github.com/go-git/go-billy/v5/osfs"
	gogit "github.com/go-git/go-git/v5"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	gitssh "github.com/go-git/go-git/v5/plumbing/transport/ssh"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"
)

func TestCloneRepo(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		srvUsername string
		srvPassword string
		username    string
		password    string
		mungeURL    func(*string)
		expectError string
		expectClone bool
	}{
		{
			name:        "no auth",
			expectClone: true,
		},
		{
			name:        "auth",
			srvUsername: "user",
			srvPassword: "password",
			username:    "user",
			password:    "password",
			expectClone: true,
		},
		{
			name:        "auth but no creds",
			srvUsername: "user",
			srvPassword: "password",
			expectClone: false,
			expectError: "authentication required",
		},
		{
			name:        "invalid auth",
			srvUsername: "user",
			srvPassword: "password",
			username:    "notuser",
			password:    "notpassword",
			expectClone: false,
			expectError: "authentication required",
		},
		{
			name:        "tokenish username",
			srvUsername: "tokentokentoken",
			srvPassword: "",
			username:    "tokentokentoken",
			password:    "",
			expectClone: true,
		},
		{
			name: "whitespace in URL",
			mungeURL: func(u *string) {
				if u == nil {
					t.Errorf("expected non-nil URL")
					return
				}
				*u = "  " + *u + "  "
				t.Logf("munged URL: %q", *u)
			},
			expectClone: true,
		},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// We do not overwrite a repo if one is already present.
			t.Run("AlreadyCloned", func(t *testing.T) {
				if !tc.expectClone {
					t.Skip("cannot test already-cloned when the initial clone is expected to fail")
				}
				srvFS := memfs.New()
				_ = gittest.NewRepo(t, srvFS, gittest.Commit(t, "README.md", "Hello, world!", "Wow!"))
				authMW := mwtest.BasicAuthMW(tc.srvUsername, tc.srvPassword)
				srv := httptest.NewServer(authMW(gittest.NewServer(srvFS)))
				if tc.mungeURL != nil {
					tc.mungeURL(&srv.URL)
				}
				clientFS := memfs.New()
				// Clone once so the repo exists in the layout CloneRepo expects.
				cloned, err := git.CloneRepo(context.Background(), t.Logf, git.CloneRepoOptions{
					Path:    "/",
					RepoURL: srv.URL,
					Storage: clientFS,
					RepoAuth: &githttp.BasicAuth{
						Username: tc.username,
						Password: tc.password,
					},
				})
				require.NoError(t, err)
				require.True(t, cloned)

				// Second call: repo already exists, must be a no-op.
				cloned, err = git.CloneRepo(context.Background(), t.Logf, git.CloneRepoOptions{
					Path:    "/",
					RepoURL: srv.URL,
					Storage: clientFS,
				})
				require.NoError(t, err)
				require.False(t, cloned)
			})

			// Basic Auth
			t.Run("BasicAuth", func(t *testing.T) {
				t.Parallel()
				srvFS := memfs.New()
				_ = gittest.NewRepo(t, srvFS, gittest.Commit(t, "README.md", "Hello, world!", "Wow!"))
				authMW := mwtest.BasicAuthMW(tc.srvUsername, tc.srvPassword)
				srv := httptest.NewServer(authMW(gittest.NewServer(srvFS)))
				if tc.mungeURL != nil {
					tc.mungeURL(&srv.URL)
				}
				clientFS := memfs.New()

				cloned, err := git.CloneRepo(context.Background(), t.Logf, git.CloneRepoOptions{
					Path:    "/workspace",
					RepoURL: srv.URL,
					Storage: clientFS,
					RepoAuth: &githttp.BasicAuth{
						Username: tc.username,
						Password: tc.password,
					},
				})
				require.Equal(t, tc.expectClone, cloned)
				if tc.expectError != "" {
					require.ErrorContains(t, err, tc.expectError)
					return
				}
				require.NoError(t, err)
				require.True(t, cloned)

				readme := mustRead(t, clientFS, "/workspace/README.md")
				require.Equal(t, "Hello, world!", readme)
				gitConfig := mustRead(t, clientFS, "/workspace/.git/config")
				// Ensure we do not modify the git URL that folks pass in.
				require.Contains(t, gitConfig, strings.TrimSpace(srv.URL))
			})

			// In-URL-style auth e.g. http://user:password@host:port
			t.Run("InURL", func(t *testing.T) {
				t.Parallel()
				srvFS := memfs.New()
				_ = gittest.NewRepo(t, srvFS, gittest.Commit(t, "README.md", "Hello, world!", "Wow!"))
				authMW := mwtest.BasicAuthMW(tc.srvUsername, tc.srvPassword)
				srv := httptest.NewServer(authMW(gittest.NewServer(srvFS)))
				authURL, err := url.Parse(srv.URL)
				require.NoError(t, err)
				authURL.User = url.UserPassword(tc.username, tc.password)
				cloneURL := authURL.String()
				if tc.mungeURL != nil {
					tc.mungeURL(&cloneURL)
				}

				clientFS := memfs.New()

				cloned, err := git.CloneRepo(context.Background(), t.Logf, git.CloneRepoOptions{
					Path:    "/workspace",
					RepoURL: cloneURL,
					Storage: clientFS,
				})
				require.Equal(t, tc.expectClone, cloned)
				if tc.expectError != "" {
					require.ErrorContains(t, err, tc.expectError)
					return
				}
				require.NoError(t, err)
				require.True(t, cloned)

				readme := mustRead(t, clientFS, "/workspace/README.md")
				require.Equal(t, "Hello, world!", readme)
				gitConfig := mustRead(t, clientFS, "/workspace/.git/config")
				// Ensure we do not modify the git URL that folks pass in.
				require.Contains(t, gitConfig, strings.TrimSpace(cloneURL))
			})
		})
	}
}

func TestShallowCloneRepo(t *testing.T) {
	t.Parallel()

	t.Run("NotEmpty", func(t *testing.T) {
		t.Parallel()
		srvFS := memfs.New()
		_ = gittest.NewRepo(t, srvFS,
			gittest.Commit(t, "README.md", "Hello, world!", "Many wow!"),
			gittest.Commit(t, "foo", "bar!", "Such commit!"),
			gittest.Commit(t, "baz", "qux", "V nice!"),
		)
		authMW := mwtest.BasicAuthMW("test", "test")
		srv := httptest.NewServer(authMW(gittest.NewServer(srvFS)))

		clientFS := memfs.New()
		// Not empty.
		err := clientFS.MkdirAll("/repo", 0o500)
		require.NoError(t, err)
		f, err := clientFS.Create("/repo/not-empty")
		require.NoError(t, err)
		require.NoError(t, f.Close())

		err = git.ShallowCloneRepo(context.Background(), t.Logf, git.CloneRepoOptions{
			Path:    "/repo",
			RepoURL: srv.URL,
			Storage: clientFS,
			RepoAuth: &githttp.BasicAuth{
				Username: "test",
				Password: "test",
			},
		})
		require.Error(t, err)
	})
	t.Run("OK", func(t *testing.T) {
		// 2024/08/01 13:22:08 unsupported capability: shallow
		// clone "http://127.0.0.1:41499": unexpected client error: unexpected requesting "http://127.0.0.1:41499/git-upload-pack" status code: 500
		t.Skip("The gittest server doesn't support shallow cloning, skip for now...")

		t.Parallel()
		srvFS := memfs.New()
		_ = gittest.NewRepo(t, srvFS,
			gittest.Commit(t, "README.md", "Hello, world!", "Many wow!"),
			gittest.Commit(t, "foo", "bar!", "Such commit!"),
			gittest.Commit(t, "baz", "qux", "V nice!"),
		)
		authMW := mwtest.BasicAuthMW("test", "test")
		srv := httptest.NewServer(authMW(gittest.NewServer(srvFS)))

		clientFS := memfs.New()

		err := git.ShallowCloneRepo(context.Background(), t.Logf, git.CloneRepoOptions{
			Path:    "/repo",
			RepoURL: srv.URL,
			Storage: clientFS,
			RepoAuth: &githttp.BasicAuth{
				Username: "test",
				Password: "test",
			},
		})
		require.NoError(t, err)
		for _, path := range []string{"README.md", "foo", "baz"} {
			_, err := clientFS.Stat(filepath.Join("/repo", path))
			require.NoError(t, err)
		}
	})
}

func TestCloneRepoSSH(t *testing.T) {
	t.Parallel()

	t.Run("Success", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		srvFS := osfs.New(tmpDir, osfs.WithBoundOS())

		_ = gittest.NewRepo(t, srvFS, gittest.Commit(t, "README.md", "Hello, world!", "Wow!"))
		key := randKeygen(t)
		tr := gittest.NewServerSSH(t, srvFS, key.PublicKey())
		gitURL := tr.String()
		clientFS := memfs.New()

		cloned, err := git.CloneRepo(context.Background(), t.Logf, git.CloneRepoOptions{
			Path:    "/workspace",
			RepoURL: gitURL,
			Storage: clientFS,
			RepoAuth: &gitssh.PublicKeys{
				User:   "",
				Signer: key,
				HostKeyCallbackHelper: gitssh.HostKeyCallbackHelper{
					// Not testing host keys here.
					HostKeyCallback: gossh.InsecureIgnoreHostKey(),
				},
			},
		})
		require.NoError(t, err)
		require.True(t, cloned)
		require.Equal(t, "Hello, world!", mustRead(t, clientFS, "/workspace/README.md"))
	})

	t.Run("AuthFailure", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		srvFS := osfs.New(tmpDir, osfs.WithBoundOS())

		_ = gittest.NewRepo(t, srvFS, gittest.Commit(t, "README.md", "Hello, world!", "Wow!"))
		key := randKeygen(t)
		tr := gittest.NewServerSSH(t, srvFS, key.PublicKey())
		gitURL := tr.String()
		clientFS := memfs.New()

		anotherKey := randKeygen(t)
		cloned, err := git.CloneRepo(context.Background(), t.Logf, git.CloneRepoOptions{
			Path:    "/workspace",
			RepoURL: gitURL,
			Storage: clientFS,
			RepoAuth: &gitssh.PublicKeys{
				User:   "",
				Signer: anotherKey,
				HostKeyCallbackHelper: gitssh.HostKeyCallbackHelper{
					// Not testing host keys here.
					HostKeyCallback: gossh.InsecureIgnoreHostKey(),
				},
			},
		})
		require.ErrorContains(t, err, "handshake failed")
		require.False(t, cloned)
	})

	// nolint: paralleltest // t.Setenv
	t.Run("PrivateKeyHostKeyMismatch", func(t *testing.T) {
		t.Parallel()

		tmpDir := t.TempDir()
		srvFS := osfs.New(tmpDir, osfs.WithBoundOS())

		_ = gittest.NewRepo(t, srvFS, gittest.Commit(t, "README.md", "Hello, world!", "Wow!"))
		key := randKeygen(t)
		tr := gittest.NewServerSSH(t, srvFS, key.PublicKey())
		gitURL := tr.String()
		clientFS := memfs.New()

		cloned, err := git.CloneRepo(context.Background(), t.Logf, git.CloneRepoOptions{
			Path:    "/workspace",
			RepoURL: gitURL,
			Storage: clientFS,
			RepoAuth: &gitssh.PublicKeys{
				User:   "",
				Signer: key,
				HostKeyCallbackHelper: gitssh.HostKeyCallbackHelper{
					HostKeyCallback: gossh.FixedHostKey(randKeygen(t).PublicKey()),
				},
			},
		})
		require.ErrorContains(t, err, "ssh: host key mismatch")
		require.False(t, cloned)
	})
}

// nolint:paralleltest // t.Setenv for SSH_AUTH_SOCK
func TestSetupRepoAuth(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	t.Run("Empty", func(t *testing.T) {
		opts := &options.Options{}
		auth := git.SetupRepoAuth(t.Logf, opts)
		require.Nil(t, auth)
	})

	t.Run("HTTP/NoAuth", func(t *testing.T) {
		opts := &options.Options{
			GitURL: "http://host.tld/repo",
		}
		auth := git.SetupRepoAuth(t.Logf, opts)
		require.Nil(t, auth)
	})

	t.Run("HTTP/BasicAuth", func(t *testing.T) {
		opts := &options.Options{
			GitURL:      "http://host.tld/repo",
			GitUsername: "user",
			GitPassword: "pass",
		}
		auth := git.SetupRepoAuth(t.Logf, opts)
		ba, ok := auth.(*githttp.BasicAuth)
		require.True(t, ok)
		require.Equal(t, opts.GitUsername, ba.Username)
		require.Equal(t, opts.GitPassword, ba.Password)
	})

	t.Run("HTTPS/BasicAuth", func(t *testing.T) {
		opts := &options.Options{
			GitURL:      "https://host.tld/repo",
			GitUsername: "user",
			GitPassword: "pass",
		}
		auth := git.SetupRepoAuth(t.Logf, opts)
		ba, ok := auth.(*githttp.BasicAuth)
		require.True(t, ok)
		require.Equal(t, opts.GitUsername, ba.Username)
		require.Equal(t, opts.GitPassword, ba.Password)
	})

	t.Run("SSH/WithScheme", func(t *testing.T) {
		kPath := writeTestPrivateKey(t)
		opts := &options.Options{
			GitURL:               "ssh://host.tld/repo",
			GitSSHPrivateKeyPath: kPath,
		}
		auth := git.SetupRepoAuth(t.Logf, opts)
		_, ok := auth.(*gitssh.PublicKeys)
		require.True(t, ok)
	})

	t.Run("SSH/NoScheme", func(t *testing.T) {
		kPath := writeTestPrivateKey(t)
		opts := &options.Options{
			GitURL:               "git@host.tld:repo/path",
			GitSSHPrivateKeyPath: kPath,
		}
		auth := git.SetupRepoAuth(t.Logf, opts)
		_, ok := auth.(*gitssh.PublicKeys)
		require.True(t, ok)
	})

	t.Run("SSH/OtherScheme", func(t *testing.T) {
		// Anything that is not https:// or http:// is treated as SSH.
		kPath := writeTestPrivateKey(t)
		opts := &options.Options{
			GitURL:               "git://git@host.tld:12345/path",
			GitSSHPrivateKeyPath: kPath,
		}
		auth := git.SetupRepoAuth(t.Logf, opts)
		_, ok := auth.(*gitssh.PublicKeys)
		require.True(t, ok, "expected SSH auth for git:// URL")
	})

	t.Run("SSH/GitUsername", func(t *testing.T) {
		kPath := writeTestPrivateKey(t)
		opts := &options.Options{
			GitURL:               "host.tld:12345/repo/path",
			GitSSHPrivateKeyPath: kPath,
			GitUsername:          "user",
		}
		auth := git.SetupRepoAuth(t.Logf, opts)
		_, ok := auth.(*gitssh.PublicKeys)
		require.True(t, ok)
	})

	t.Run("SSH/PrivateKey", func(t *testing.T) {
		kPath := writeTestPrivateKey(t)
		opts := &options.Options{
			GitURL:               "ssh://git@host.tld/repo/path",
			GitSSHPrivateKeyPath: kPath,
		}
		auth := git.SetupRepoAuth(t.Logf, opts)
		pk, ok := auth.(*gitssh.PublicKeys)
		require.True(t, ok)
		require.NotNil(t, pk.Signer)
		actualSigner, err := gossh.ParsePrivateKey([]byte(testKey))
		require.NoError(t, err)
		require.Equal(t, actualSigner, pk.Signer)
	})

	t.Run("SSH/Base64PrivateKey", func(t *testing.T) {
		opts := &options.Options{
			GitURL:                 "ssh://git@host.tld/repo/path",
			GitSSHPrivateKeyBase64: base64EncodeTestPrivateKey(),
		}
		auth := git.SetupRepoAuth(t.Logf, opts)

		pk, ok := auth.(*gitssh.PublicKeys)
		require.True(t, ok)
		require.NotNil(t, pk.Signer)

		actualSigner, err := gossh.ParsePrivateKey([]byte(testKey))
		require.NoError(t, err)
		require.Equal(t, actualSigner, pk.Signer)
	})

	t.Run("SSH/NoAuthMethods", func(t *testing.T) {
		opts := &options.Options{
			GitURL: "git@host.tld:repo/path",
		}
		auth := git.SetupRepoAuth(t.Logf, opts)
		require.Nil(t, auth) // TODO: actually test SSH_AUTH_SOCK
	})

	t.Run("NoHostname/RepoOnly", func(t *testing.T) {
		opts := &options.Options{
			GitURL: "repo",
		}
		auth := git.SetupRepoAuth(t.Logf, opts)
		require.Nil(t, auth)
	})

	t.Run("NoHostname/Org/Repo", func(t *testing.T) {
		opts := &options.Options{
			GitURL: "org/repo",
		}
		auth := git.SetupRepoAuth(t.Logf, opts)
		require.Nil(t, auth)
	})

	t.Run("NoHostname/AbsolutePathish", func(t *testing.T) {
		opts := &options.Options{
			GitURL: "/org/repo",
		}
		auth := git.SetupRepoAuth(t.Logf, opts)
		require.Nil(t, auth)
	})

	t.Run("Whitespace", func(t *testing.T) {
		kPath := writeTestPrivateKey(t)
		opts := &options.Options{
			GitURL:               "ssh://git@host.tld/repo path",
			GitSSHPrivateKeyPath: kPath,
		}
		auth := git.SetupRepoAuth(t.Logf, opts)
		_, ok := auth.(*gitssh.PublicKeys)
		require.True(t, ok)
	})

	t.Run("LeadingTrailingWhitespace", func(t *testing.T) {
		kPath := writeTestPrivateKey(t)
		opts := &options.Options{
			GitURL:               " ssh://git@host.tld/repo/path ",
			GitSSHPrivateKeyPath: kPath,
		}
		auth := git.SetupRepoAuth(t.Logf, opts)
		_, ok := auth.(*gitssh.PublicKeys)
		require.True(t, ok)
	})
}

func mustRead(t *testing.T, fs billy.Filesystem, path string) string {
	t.Helper()
	f, err := fs.OpenFile(path, os.O_RDONLY, 0o644)
	require.NoError(t, err)
	content, err := io.ReadAll(f)
	require.NoError(t, err)
	return string(content)
}

func TestRedactURL(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		input  string
		expect string
	}{
		// Standard URLs without credentials
		{
			name:   "https no creds",
			input:  "https://github.com/org/repo.git",
			expect: "https://github.com/org/repo.git",
		},
		{
			name:   "git protocol no creds",
			input:  "git://github.com/org/repo.git",
			expect: "git://github.com/org/repo.git",
		},

		// HTTPS with various credential formats
		{
			name:   "https with user and password",
			input:  "https://user:password@github.com/org/repo.git",
			expect: "https://***@github.com/org/repo.git",
		},
		{
			name:   "https with token only (no password)",
			input:  "https://ghp_xxxxxxxxxxxx@github.com/org/repo.git",
			expect: "https://***@github.com/org/repo.git",
		},
		{
			name:   "https with user only (no password)",
			input:  "https://user@github.com/org/repo.git",
			expect: "https://***@github.com/org/repo.git",
		},
		{
			name:   "https with x-access-token",
			input:  "https://x-access-token:ghp_secret123@github.com/org/repo.git",
			expect: "https://***@github.com/org/repo.git",
		},

		// URL-encoded credentials
		{
			name:   "https with URL-encoded password",
			input:  "https://user:p%40ss%3Aw0rd@github.com/org/repo.git",
			expect: "https://***@github.com/org/repo.git",
		},
		{
			name:   "https with URL-encoded username",
			input:  "https://user%40domain:pass@github.com/org/repo.git",
			expect: "https://***@github.com/org/repo.git",
		},

		// HTTP
		{
			name:   "http with creds",
			input:  "http://user:pass@example.com/repo.git",
			expect: "http://***@example.com/repo.git",
		},

		// SSH URLs (with scheme)
		{
			name:   "ssh with user",
			input:  "ssh://git@github.com/org/repo.git",
			expect: "ssh://***@github.com/org/repo.git",
		},
		{
			name:   "ssh with different user",
			input:  "ssh://deploy@github.com/org/repo.git",
			expect: "ssh://***@github.com/org/repo.git",
		},

		// SCP-like URLs (no scheme)
		{
			name:   "scp-like git user",
			input:  "git@github.com:org/repo.git",
			expect: "***@github.com:org/repo.git",
		},
		{
			name:   "scp-like deploy user",
			input:  "deploy@host:repo.git",
			expect: "***@host:repo.git",
		},
		{
			name:   "scp-like with IP address",
			input:  "user@10.0.0.5:project.git",
			expect: "***@10.0.0.5:project.git",
		},
		{
			name:   "scp-like with token as user",
			input:  "oauth2:ghp_secret@gitlab.com:org/repo.git",
			expect: "***@gitlab.com:org/repo.git",
		},

		// IPv6 hosts
		{
			name:   "https with IPv6 and creds",
			input:  "https://user:pass@[2001:db8::1]/path/repo.git",
			expect: "https://***@[2001:db8::1]/path/repo.git",
		},
		{
			name:   "https with IPv6 no creds",
			input:  "https://[2001:db8::1]/path/repo.git",
			expect: "https://[2001:db8::1]/path/repo.git",
		},

		// Other schemes
		{
			name:   "ftp with creds",
			input:  "ftp://user:pass@host/path",
			expect: "ftp://***@host/path",
		},
		{
			name:   "sftp with user only",
			input:  "sftp://user@host/path",
			expect: "sftp://***@host/path",
		},

		// Edge cases
		{
			name:   "plain path (not a URL)",
			input:  "/local/path/to/repo",
			expect: "/local/path/to/repo",
		},
		{
			name:   "relative path",
			input:  "../sibling/repo.git",
			expect: "../sibling/repo.git",
		},
		{
			name:   "file URL",
			input:  "file:///local/repo.git",
			expect: "file:///local/repo.git",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := git.RedactURL(tc.input)
			require.Equal(t, tc.expect, got)
		})
	}
}

func TestSameHost(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		url1   string
		url2   string
		expect bool
	}{
		// Same host cases
		{
			name:   "https same host",
			url1:   "https://github.com/org/repo.git",
			url2:   "https://github.com/other/submodule.git",
			expect: true,
		},
		{
			name:   "https and scp same host",
			url1:   "https://github.com/org/repo.git",
			url2:   "git@github.com:other/submodule.git",
			expect: true,
		},
		{
			name:   "scp same host",
			url1:   "git@github.com:org/repo.git",
			url2:   "git@github.com:other/submodule.git",
			expect: true,
		},
		{
			name:   "case insensitive",
			url1:   "https://GitHub.com/org/repo.git",
			url2:   "https://github.com/other/submodule.git",
			expect: true,
		},
		{
			name:   "with port same host",
			url1:   "https://github.com:443/org/repo.git",
			url2:   "https://github.com/other/submodule.git",
			expect: true,
		},
		{
			name:   "ssh scheme same host",
			url1:   "ssh://git@github.com/org/repo.git",
			url2:   "https://github.com/other/submodule.git",
			expect: true,
		},

		// Different host cases
		{
			name:   "different hosts",
			url1:   "https://github.com/org/repo.git",
			url2:   "https://gitlab.com/other/submodule.git",
			expect: false,
		},
		{
			name:   "scp different hosts",
			url1:   "git@github.com:org/repo.git",
			url2:   "git@evil.com:exfiltrate/creds.git",
			expect: false,
		},
		{
			name:   "subdomain is different",
			url1:   "https://github.com/org/repo.git",
			url2:   "https://api.github.com/other/submodule.git",
			expect: false,
		},

		// Edge cases
		{
			name:   "empty url1",
			url1:   "",
			url2:   "https://github.com/other/submodule.git",
			expect: false,
		},
		{
			name:   "relative url",
			url1:   "https://github.com/org/repo.git",
			url2:   "../other/submodule.git",
			expect: false,
		},
		{
			name:   "file path",
			url1:   "https://github.com/org/repo.git",
			url2:   "/local/path/to/repo",
			expect: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := git.SameHost(tc.url1, tc.url2)
			require.Equal(t, tc.expect, got)
		})
	}
}

func TestResolveSubmoduleURL(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		parentURL string
		subURL    string
		expect    string
		expectErr string
	}{
		{
			name:      "absolute",
			parentURL: "https://example.com/org/main.git",
			subURL:    "https://github.com/other/repo.git",
			expect:    "https://github.com/other/repo.git",
		},
		{
			name:      "relativeSibling",
			parentURL: "https://example.com/org/main.git",
			subURL:    "../deps/lib.git",
			expect:    "https://example.com/org/deps/lib.git",
		},
		{
			name:      "relativeChild",
			parentURL: "https://example.com/org/main.git",
			subURL:    "./extras/tool.git",
			expect:    "https://example.com/org/main.git/extras/tool.git",
		},
		{
			name:      "scpRelativeSibling",
			parentURL: "git@github.com:org/main.git",
			subURL:    "../deps/lib.git",
			expect:    "git@github.com:org/deps/lib.git",
		},
		{
			name:      "scpRelativeChild",
			parentURL: "git@github.com:org/main.git",
			subURL:    "./extras/tool.git",
			expect:    "git@github.com:org/main.git/extras/tool.git",
		},
		{
			name:      "scpMultiLevelUp",
			parentURL: "git@github.com:a/b/c/repo.git",
			subURL:    "../../other/lib.git",
			expect:    "git@github.com:a/b/other/lib.git",
		},
		{
			name:      "scpWithPort",
			parentURL: "git@github.com:2222:org/main.git",
			subURL:    "../deps/lib.git",
			expect:    "git@github.com:2222:org/deps/lib.git",
		},
		{
			name:      "scpNoUserRelativeSibling",
			parentURL: "github.com:org/main.git",
			subURL:    "../deps/lib.git",
			expect:    "github.com:org/deps/lib.git",
		},
		{
			name:      "scpIPAddressRelativeSibling",
			parentURL: "deploy@192.168.1.50:repos/main.git",
			subURL:    "../deps/lib.git",
			expect:    "deploy@192.168.1.50:repos/deps/lib.git",
		},
		{
			name:      "httpsMultiLevelUp",
			parentURL: "https://example.com/a/b/c/repo.git",
			subURL:    "../../other/lib.git",
			expect:    "https://example.com/a/b/other/lib.git",
		},
		{
			name:      "scpParentWithAbsoluteSubmodule",
			parentURL: "git@github.com:org/main.git",
			subURL:    "https://github.com/other/submodule.git",
			expect:    "https://github.com/other/submodule.git",
		},
		{
			name:      "httpsParentWithTokenStripped",
			parentURL: "https://token123@github.com/org/main.git",
			subURL:    "../deps/lib.git",
			expect:    "https://github.com/org/deps/lib.git",
		},
		{
			name:      "httpsParentWithUserPassStripped",
			parentURL: "https://user:pass@example.com/org/main.git",
			subURL:    "./extras/tool.git",
			expect:    "https://example.com/org/main.git/extras/tool.git",
		},
		{
			name:      "sshSchemeUserPreserved",
			parentURL: "ssh://deploy@host.tld/org/main.git",
			subURL:    "../deps/lib.git",
			expect:    "ssh://deploy@host.tld/org/deps/lib.git",
		},
		{
			name:      "sshSchemePasswordStripped",
			parentURL: "ssh://deploy:secret@host.tld/org/main.git",
			subURL:    "../deps/lib.git",
			expect:    "ssh://deploy@host.tld/org/deps/lib.git",
		},
		{
			name:      "gitSchemeRelative",
			parentURL: "git://host.tld/org/main.git",
			subURL:    "../deps/lib.git",
			expect:    "git://host.tld/org/deps/lib.git",
		},
		{
			name:      "unparseableParent",
			parentURL: "https://[bad-bracket",
			subURL:    "./child",
			expectErr: "parse parent URL",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, err := git.ResolveSubmoduleURL(c.parentURL, c.subURL)
			if c.expectErr != "" {
				require.ErrorContains(t, err, c.expectErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, c.expect, got)
		})
	}
}

func TestCloneOptionsFromOptions_Submodules(t *testing.T) {
	t.Parallel()

	fs := memfs.New()
	opts := options.Options{
		Filesystem:             fs,
		WorkspaceFolder:        "/workspace",
		GitURL:                 "https://example.com/example/repo.git",
		GitCloneSubmoduleDepth: 10,
		GitCloneThinPack:       true,
	}

	cloneOpts, err := git.CloneOptionsFromOptions(t.Logf, opts)
	require.NoError(t, err)
	require.Equal(t, 10, cloneOpts.SubmoduleDepth)
}

// Regression: git.Open must find a repo that CloneRepo previously
// created. Before the fix, the storer and worktree arguments were
// swapped, so Open looked for HEAD at the worktree root instead of
// .git/ and returned ErrRepositoryNotExists on every restart.
func TestCloneRepo_RestartFindsExistingRepo(t *testing.T) {
	t.Parallel()

	srvFS := memfs.New()
	_ = gittest.NewRepo(t, srvFS, gittest.Commit(t, "README.md", "hello", "init"))
	srv := httptest.NewServer(mwtest.BasicAuthMW("", "")(gittest.NewServer(srvFS)))
	t.Cleanup(srv.Close)

	clientFS := memfs.New()
	cloned, err := git.CloneRepo(context.Background(), t.Logf, git.CloneRepoOptions{
		Path:    "/workspace",
		RepoURL: srv.URL,
		Storage: clientFS,
	})
	require.NoError(t, err)
	require.True(t, cloned)

	// Second call simulates a workspace restart. The repo exists on
	// disk; CloneRepo must detect it and return (false, nil).
	cloned, err = git.CloneRepo(context.Background(), t.Logf, git.CloneRepoOptions{
		Path:    "/workspace",
		RepoURL: srv.URL,
		Storage: clientFS,
	})
	require.NoError(t, err)
	require.False(t, cloned, "second CloneRepo call must detect the existing repo")
}

// Regression: a failed submodule clone must not leave behind a .git
// directory that blocks all future retries. Before the fix, MkdirAll
// created .git before CloneContext, and a clone failure left it in
// place. The next start's Stat(".git") found it, entered the
// already-cloned path, and failed permanently.
func TestCloneRepo_SubmoduleCloneFailureAllowsRetry(t *testing.T) {
	t.Parallel()

	// Submodule server that rejects all requests.
	subSrv := httptest.NewServer(mwtest.BasicAuthMW("secret", "secret")(gittest.NewServer(memfs.New())))
	t.Cleanup(subSrv.Close)

	// Parent server with a submodule pointing at the rejecting server.
	subFS := memfs.New()
	subRepo := gittest.NewRepo(t, subFS, gittest.Commit(t, "f.txt", "x", "init"))
	subHead, err := subRepo.Head()
	require.NoError(t, err)

	parentFS := memfs.New()
	_ = gittest.NewRepo(t, parentFS,
		gittest.Commit(t, "README.md", "hello", "init"),
		gittest.CommitSubmodule(t, "sub", subSrv.URL, subHead.Hash()),
	)
	parentSrv := httptest.NewServer(mwtest.BasicAuthMW("", "")(gittest.NewServer(parentFS)))
	t.Cleanup(parentSrv.Close)

	clientFS := memfs.New()

	// First attempt: clone succeeds but submodule init fails (auth).
	_, err = git.CloneRepo(context.Background(), t.Logf, git.CloneRepoOptions{
		Path:           "/workspace",
		RepoURL:        parentSrv.URL,
		Storage:        clientFS,
		SubmoduleDepth: 1,
	})
	require.Error(t, err, "submodule clone should fail")

	// The submodule's .git must have been cleaned up.
	workFS, err := clientFS.Chroot("/workspace")
	require.NoError(t, err)
	subModFS, err := workFS.Chroot("sub")
	require.NoError(t, err)
	_, statErr := subModFS.Stat(".git")
	require.Error(t, statErr, ".git must not exist after failed clone")
}

// generates a random ed25519 private key
func randKeygen(t *testing.T) gossh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	signer, err := gossh.NewSignerFromKey(key)
	require.NoError(t, err)
	return signer
}

// nolint:gosec // Throw-away key for testing. DO NOT REUSE.
var testKey = `-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACBXOGgAge/EbcejqASqZa6s8PFXZle56DiGEt0VYnljuwAAAKgM05mUDNOZ
lAAAAAtzc2gtZWQyNTUxOQAAACBXOGgAge/EbcejqASqZa6s8PFXZle56DiGEt0VYnljuw
AAAEDCawwtjrM4AGYXD1G6uallnbsgMed4cfkFsQ+mLZtOkFc4aACB78Rtx6OoBKplrqzw
8VdmV7noOIYS3RVieWO7AAAAHmNpYW5AY2RyLW1icC1mdmZmdzBuOHEwNXAuaG9tZQECAw
QFBgc=
-----END OPENSSH PRIVATE KEY-----`

func writeTestPrivateKey(t *testing.T) string {
	t.Helper()
	tmpDir := t.TempDir()
	kPath := filepath.Join(tmpDir, "test.key")
	require.NoError(t, os.WriteFile(kPath, []byte(testKey), 0o600))
	return kPath
}

func base64EncodeTestPrivateKey() string {
	return base64.StdEncoding.EncodeToString([]byte(testKey))
}

func TestCloneRepoSubmoduleURLChange(t *testing.T) {
	t.Parallel()

	subFS := memfs.New()
	sub := gittest.NewRepo(t, subFS, gittest.Commit(t, "file", "first", "initial"))
	head, err := sub.Head()
	require.NoError(t, err)
	oldHandler := gittest.NewServer(subFS)
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("unexpected auth on the original submodule server")
		}
		oldHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(old.Close)

	parentFS := memfs.New()
	gittest.NewRepo(t, parentFS, gittest.CommitSubmodule(t, "sub", old.URL, head.Hash()))
	mux := http.NewServeMux()
	mux.Handle("/", gittest.NewServer(parentFS))
	mux.Handle("/sub/", http.StripPrefix("/sub", gittest.NewServer(subFS)))
	parent := httptest.NewServer(mwtest.BasicAuthMW("parent", "pass")(mux))
	t.Cleanup(parent.Close)

	dir := t.TempDir()
	opts := git.CloneRepoOptions{
		Storage:        osfs.New(dir),
		Path:           "workspace",
		RepoURL:        parent.URL,
		RepoAuth:       &githttp.BasicAuth{Username: "parent", Password: "pass"},
		SubmoduleDepth: 2,
	}
	_, err = git.CloneRepo(t.Context(), t.Logf, opts)
	require.NoError(t, err)

	// The next checkout points to a new URL and a commit missing locally.
	nestedFS := memfs.New()
	nested := gittest.NewRepo(t, nestedFS, gittest.Commit(t, "file", "nested", "initial"))
	nestedHead, err := nested.Head()
	require.NoError(t, err)
	mux.Handle("/nested/", http.StripPrefix("/nested", gittest.NewServer(nestedFS)))
	gittest.CommitSubmodule(t, "nested", "../nested", nestedHead.Hash())(subFS, sub)
	head, err = sub.Head()
	require.NoError(t, err)
	workspace := filepath.Join(dir, opts.Path)
	local, err := gogit.PlainOpen(workspace)
	require.NoError(t, err)
	idx, err := local.Storer.Index()
	require.NoError(t, err)
	link, err := idx.Entry("sub")
	require.NoError(t, err)
	link.Hash = head.Hash()
	require.NoError(t, local.Storer.SetIndex(idx))
	require.NoError(t, os.WriteFile(filepath.Join(workspace, ".gitmodules"), []byte("[submodule \"sub\"]\npath = sub\nurl = ./sub\n"), 0o644))

	cloned, err := git.CloneRepo(t.Context(), t.Logf, opts)
	require.NoError(t, err)
	require.False(t, cloned)
	require.FileExists(t, filepath.Join(workspace, "sub", "nested", "file"))
}

// TestCloneRepoSubmoduleOriginAuth checks the Authorization header sent to submodules.
func TestCloneRepoSubmoduleOriginAuth(t *testing.T) {
	t.Parallel()

	const (
		parentUser = "parent-user"
		parentPass = "parent-pass"
	)

	cases := []struct {
		name         string
		subURL       func(parent, separate string) string
		wantAuthSeen bool
	}{
		{
			name:         "RelativeURLForwardsAuth",
			subURL:       func(_, _ string) string { return "./sub" },
			wantAuthSeen: true,
		},
		{
			name: "CrossHostWithholdsAuth",
			subURL: func(parent, _ string) string {
				return strings.Replace(parent, "127.0.0.1", "localhost", 1) + "/sub"
			},
		},
		{
			name:   "DifferentPortWithholdsAuth",
			subURL: func(_, separate string) string { return separate },
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Build the submodule repository in memory.
			subFS := memfs.New()
			subRepo := gittest.NewRepo(t, subFS,
				gittest.Commit(t, "subfile.txt", "submodule content", "submodule init"),
			)
			subHead, err := subRepo.Head()
			require.NoError(t, err)
			subHash := subHead.Hash()

			// Wrap the submodule server with an observer that records any
			// request that carried an Authorization header. The submodule
			// server itself does not require auth; we only care about whether
			// the client offered the parent credentials.
			var (
				authMu   sync.Mutex
				authSeen bool
			)
			observer := func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Header.Get("Authorization") != "" {
						authMu.Lock()
						authSeen = true
						authMu.Unlock()
					}
					next.ServeHTTP(w, r)
				})
			}
			subHandler := observer(gittest.NewServer(subFS))
			subSrv := httptest.NewServer(subHandler)
			t.Cleanup(subSrv.Close)

			mux := http.NewServeMux()
			mux.Handle("/sub/", http.StripPrefix("/sub", subHandler))
			parentSrv := httptest.NewServer(mux)
			t.Cleanup(parentSrv.Close)
			subURLInGitmodules := tc.subURL(parentSrv.URL, subSrv.URL)
			parentFS := memfs.New()
			_ = gittest.NewRepo(t, parentFS,
				gittest.Commit(t, "README.md", "parent readme", "parent init"),
				gittest.CommitSubmodule(t, "submod", subURLInGitmodules, subHash),
			)
			mux.Handle("/", mwtest.BasicAuthMW(parentUser, parentPass)(gittest.NewServer(parentFS)))

			// Clone the parent with credentials and submodule recursion enabled.
			clientFS := memfs.New()
			_, err = git.CloneRepo(context.Background(), t.Logf, git.CloneRepoOptions{
				Path:    "/workspace",
				RepoURL: parentSrv.URL,
				Storage: clientFS,
				RepoAuth: &githttp.BasicAuth{
					Username: parentUser,
					Password: parentPass,
				},
				SubmoduleDepth: 5,
			})
			require.NoError(t, err)

			authMu.Lock()
			got := authSeen
			authMu.Unlock()
			require.Equal(t, tc.wantAuthSeen, got,
				"unexpected Authorization header presence on submodule requests")
		})
	}
}
