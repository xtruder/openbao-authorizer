package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	authorizerv1 "github.com/xtruder/openbao-authorizer/gen/go/openbao/authorizer/v1"
)

// fakeGitHubToken serves github/token/project-a like the GitHub plugin,
// denying it until allowed reports true.
func fakeGitHubToken(t *testing.T, allowed func() bool) fakeOpenBaoServer {
	t.Helper()
	return fakeGitHubTokenAt(t, "github/token/project-a", allowed)
}

// fakeGitHubTokenAt serves path like the GitHub plugin.
func fakeGitHubTokenAt(t *testing.T, path string, allowed func() bool) fakeOpenBaoServer {
	t.Helper()
	count := &counter{}
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Header.Get("X-Vault-Token") != testToken || request.URL.Path != "/v1/"+path {
			http.Error(response, "unexpected request", http.StatusBadRequest)
			return
		}

		count.add()
		response.Header().Set("Content-Type", "application/json")
		if !allowed() {
			response.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(response, `{"errors":["permission denied"]}`)
			return
		}

		_, _ = fmt.Fprint(response, `{"data":{"token":"ghs_installation","expires_at":"2026-11-13T10:00:00Z","org_name":"example"}}`)
	}))
	t.Cleanup(server.Close)
	return fakeOpenBaoServer{Server: server, count: count}
}

// runGitCredential runs the helper as git does, with request on stdin.
func runGitCredential(t *testing.T, request string, arguments ...string) (string, error) {
	t.Helper()
	root := newRootCommand(runCredentials)
	root.SetArgs(append([]string{"git-credential"}, arguments...))
	root.SetIn(strings.NewReader(request))
	var stdout bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&bytes.Buffer{})
	err := root.ExecuteContext(t.Context())
	return stdout.String(), err
}

func TestGitCredentialAnswersWithTheToken(t *testing.T) {
	openBao := fakeGitHubToken(t, func() bool { return true })
	setupEnvironment(t, "", openBao.URL)

	got, err := runGitCredential(t, "protocol=https\nhost=github.com\n\n", "github/token/project-a", "get")
	want := "username=x-access-token\npassword=ghs_installation\npassword_expiry_utc=1794564000\n"
	if err != nil || got != want {
		t.Fatalf("get = %q, %v; want %q", got, err, want)
	}

	// Nothing is stored, so store and erase only consume the request.
	for _, operation := range []string{"store", "erase"} {
		if got, err := runGitCredential(t, "protocol=https\nhost=github.com\npassword=x\n\n", "github/token/project-a", operation); err != nil || got != "" {
			t.Fatalf("%s = %q, %v", operation, got, err)
		}
	}

	if openBao.reads() != 1 {
		t.Fatalf("OpenBao reads = %d, want 1", openBao.reads())
	}
}

func TestGitCredentialRequestsAccessWithTheURL(t *testing.T) {
	authorizer := newFakeAuthorizer(t)
	authorizer.created = testRequest(item("item-1", "github/token/project-a", pending))
	authorizer.watches = []watchScript{{messages: []*authorizerv1.WatchGrantRequestResponse{
		snapshot(item("item-1", "github/token/project-a", approved)),
	}}}
	openBao := fakeGitHubToken(t, func() bool { return authorizer.watchCount() > 0 })
	setupEnvironment(t, authorizer.url, openBao.URL)

	got, err := runGitCredential(t, "protocol=https\nhost=github.com\npath=example/app.git\n\n", "github/token/project-a", "get")
	if err != nil || !strings.Contains(got, "password=ghs_installation\n") {
		t.Fatalf("get = %q, %v", got, err)
	}

	want := &authorizerv1.CreateGrantRequestRequest{
		Reason: "git access to https://github.com/example/app.git",
		Items:  []*authorizerv1.PermissionItemInput{{Path: "github/token/project-a", Capabilities: []string{"read"}}},
	}
	if filed := authorizer.inputs(); len(filed) != 1 || !proto.Equal(filed[0], want) {
		t.Fatalf("filed %v, want %v", filed, want)
	}
}

func TestGitCredentialErrors(t *testing.T) {
	openBao := fakeGitHubToken(t, func() bool { return true })
	setupEnvironment(t, "", openBao.URL)
	for _, arguments := range [][]string{{}, {"github/token/project-a"}, {"github/token/project-a", "list"}} {
		if _, err := runGitCredential(t, "", arguments...); exitCode(err) != exitUsage {
			t.Errorf("%v: error = %v", arguments, err)
		}
	}

	if _, err := runGitCredential(t, "\n", "--field", "missing", "github/token/project-a", "get"); err == nil {
		t.Fatal("answered without the field")
	}
}

func TestExpandGitCredentialPath(t *testing.T) {
	for urlPath, want := range map[string]string{
		"xtruder/openbao-authorizer.git": "github/token/project-xtruder-openbao-authorizer",
		"/Xtruder/HomeLab":               "github/token/project-xtruder-homelab",
		"org/repo.git/info/refs":         "github/token/project-org-repo",
		"":                               "",
		"org":                            "",
		"org/..":                         "",
		"org/a%2Fb":                      "",
		"{owner}/{repo}":                 "",
	} {
		got, err := expandGitCredentialPath("github/token/project-{owner}-{repo}", urlPath)
		if want == "" {
			if err == nil {
				t.Errorf("%q: path %q, want an error", urlPath, got)
			}

			continue
		}

		if err != nil || got != want {
			t.Errorf("%q: path %q, %v; want %q", urlPath, got, err, want)
		}
	}

	if _, err := expandGitCredentialPath("github/token/project-{owner}-{repo}", ""); err == nil || !strings.Contains(err.Error(), "useHttpPath") {
		t.Fatalf("missing path: %v", err)
	}
}

func TestGitCredentialTemplateServesEachRepository(t *testing.T) {
	openBao := fakeGitHubTokenAt(t, "github/token/project-xtruder-homelab", func() bool { return true })
	setupEnvironment(t, "", openBao.URL)

	got, err := runGitCredential(t, "protocol=https\nhost=github.com\npath=xtruder/homelab.git\n\n", "github/token/project-{owner}-{repo}", "get")
	if err != nil || !strings.Contains(got, "password=ghs_installation\n") {
		t.Fatalf("get = %q, %v", got, err)
	}
}

func TestGitCredentialDoesNotInferOwnerFallback(t *testing.T) {
	authorizer := newFakeAuthorizer(t)
	authorizer.grantables = []*authorizerv1.Grantable{{
		Name: "github-token", Path: "github/token/project-*",
		Paths: []string{"github/token/project-other", "github/token/project-xtruder-homelab"},
	}}
	openBao := fakeGitHubTokenAt(t, "github/token/project-other-repo", func() bool { return false })
	setupEnvironment(t, authorizer.url, openBao.URL)

	_, err := runGitCredential(t, "protocol=https\nhost=github.com\npath=other/repo.git\n\n", "github/token/project-{owner}-{repo}", "get")
	if err == nil || !strings.Contains(err.Error(), "isn't in the catalog") || !strings.Contains(err.Error(), "project-xtruder-homelab") {
		t.Fatalf("error = %v", err)
	}

	if len(authorizer.inputs()) != 0 {
		t.Fatal("filed a request for a repository without a credential")
	}
}

func TestGitCredentialUsesExplicitFallbackPath(t *testing.T) {
	const repoPath = "github/token/project-offlinehacker-graph"
	const otherRepoPath = "github/token/project-offlinehacker-dotfiles"
	const primary = "github/token/project-{owner}-{repo}"
	t.Run("owner template", func(t *testing.T) {
		testGitCredentialFallback(t, repoPath, "github/token/project-offlinehacker", otherRepoPath,
			"--fallback-path", "github/token/project-{owner}", primary, "get")
	})
	t.Run("template on another mount", func(t *testing.T) {
		testGitCredentialFallback(t, repoPath, "github-enterprise/token/team-offlinehacker", "github/token/project-offlinehacker",
			"--fallback-path", "github-enterprise/token/team-{owner}", primary, "get")
	})
	t.Run("literal path", func(t *testing.T) {
		testGitCredentialFallback(t, repoPath, "github/token/shared", otherRepoPath,
			"--fallback-path", "github/token/shared", repoPath, "get")
	})
}

func testGitCredentialFallback(t *testing.T, repoPath, fallbackPath, otherRepoPath string, arguments ...string) {
	t.Helper()
	authorizer := newFakeAuthorizer(t)
	authorizer.grantables = []*authorizerv1.Grantable{{
		Name: "github-token", Path: "*",
		Paths: []string{fallbackPath, otherRepoPath},
	}}
	authorizer.created = testRequest(item("item-1", fallbackPath, pending))
	authorizer.watches = []watchScript{{messages: []*authorizerv1.WatchGrantRequestResponse{
		snapshot(item("item-1", fallbackPath, approved)),
	}}}
	openBao := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/v1/" + repoPath:
			response.WriteHeader(http.StatusForbidden)
		case "/v1/" + fallbackPath:
			if authorizer.watchCount() > 0 {
				_, _ = fmt.Fprint(response, `{"data":{"token":"ghs_owner"}}`)
				return
			}

			response.WriteHeader(http.StatusForbidden)
		default:
			response.WriteHeader(http.StatusBadRequest)
		}

		_, _ = fmt.Fprint(response, `{"errors":["permission denied"]}`)
	}))
	t.Cleanup(openBao.Close)
	setupEnvironment(t, authorizer.url, openBao.URL)

	got, err := runGitCredential(t, "protocol=https\nhost=github.com\npath=offlinehacker/graph.git\n\n", arguments...)
	if err != nil || got != "username=x-access-token\npassword=ghs_owner\n" {
		t.Fatalf("get = %q, %v", got, err)
	}

	want := &authorizerv1.CreateGrantRequestRequest{
		Reason: "git access to https://github.com/offlinehacker/graph.git",
		Items:  []*authorizerv1.PermissionItemInput{{Path: fallbackPath, Capabilities: []string{"read"}}},
	}
	if filed := authorizer.inputs(); len(filed) != 1 || !proto.Equal(filed[0], want) {
		t.Fatalf("filed %v, want %v", filed, want)
	}
}

func TestGitCredentialTemplateKeepsCatalogedRepositoryRole(t *testing.T) {
	const ownerPath = "github/token/project-offlinehacker"
	const repoPath = ownerPath + "-graph"
	authorizer := newFakeAuthorizer(t)
	authorizer.grantables = []*authorizerv1.Grantable{{
		Name: "github-token", Path: "github/token/project-*",
		Paths: []string{ownerPath, repoPath},
	}}
	authorizer.created = testRequest(item("item-1", repoPath, pending))
	authorizer.watches = []watchScript{{messages: []*authorizerv1.WatchGrantRequestResponse{
		snapshot(item("item-1", repoPath, rejected)),
	}}}
	openBao := fakeGitHubTokenAt(t, repoPath, func() bool { return false })
	setupEnvironment(t, authorizer.url, openBao.URL)

	got, err := runGitCredential(t, "protocol=https\nhost=github.com\npath=offlinehacker/graph.git\n\n",
		"--fallback-path", "github/token/project-{owner}", "github/token/project-{owner}-{repo}", "get")
	if got != "" || exitCode(err) != exitNotGranted {
		t.Fatalf("get = %q, %v; want rejected repository Grant", got, err)
	}

	want := &authorizerv1.CreateGrantRequestRequest{
		Reason: "git access to https://github.com/offlinehacker/graph.git",
		Items:  []*authorizerv1.PermissionItemInput{{Path: repoPath, Capabilities: []string{"read"}}},
	}
	if filed := authorizer.inputs(); len(filed) != 1 || !proto.Equal(filed[0], want) {
		t.Fatalf("filed %v, want %v", filed, want)
	}
}
