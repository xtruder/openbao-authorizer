package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

func newGitCredentialCommand() *cobra.Command {
	var field, fallbackPath string
	command := &cobra.Command{
		Use:   "git-credential [--field FIELD] [--fallback-path PATH] <openbao-path> get|store|erase",
		Short: "Act as a git credential helper that answers with an OpenBao credential",
		Long: `Implements git's credential helper protocol: get reads <openbao-path> and
answers with username x-access-token and the field FIELD (default token) as
the password, such as a GitHub App installation token from
github/token/project-<name>. An expires_at field becomes password_expiry_utc,
so git doesn't reuse an expired token. Nothing is stored: store and erase do
nothing, and every get reads OpenBao again.

On permission denied it files a Grant Request for <openbao-path>=read with the
reason from BAO_REASON, else "git access to <url>", and waits for a decision.

{owner} and {repo} in the path become the first two segments of the URL's
path, lowercased and without .git, so one helper serves every repository; git
sends the path only with useHttpPath. Before filing a request, the helper
checks the catalog. --fallback-path supplies a second path or template.
The fallback is used only when the catalog lists it and confirms the primary
path is absent.
git passes the operation after the arguments in the helper's command:

  [credential "https://github.com"]
      useHttpPath = true
      helper = "!bao-cred git-credential github/token/project-{owner}-{repo}"`,
		Example: `  git config --global credential.https://github.com.useHttpPath true
  git config --global credential.https://github.com.helper \
    '!bao-cred git-credential github/token/project-{owner}-{repo}'`,
		Args: func(_ *cobra.Command, arguments []string) error {
			if len(arguments) != 2 {
				return usageError(errors.New("git-credential needs an OpenBao path and an operation: get, store, or erase"))
			}

			return nil
		},
		RunE: func(command *cobra.Command, arguments []string) error {
			switch arguments[1] {
			case "get":
				return runGitCredentialGet(command.Context(), identityFlag(command), arguments[0], fallbackPath, field,
					command.InOrStdin(), command.OutOrStdout(), command.ErrOrStderr())
			case "store", "erase":
				// Credentials expire within the hour; there is nothing to keep.
				_, err := io.Copy(io.Discard, command.InOrStdin())
				return err
			default:
				return usageError(fmt.Errorf("unknown git credential operation %q: use get, store, or erase", arguments[1]))
			}
		},
	}

	command.Flags().StringVar(&field, "field", "token", "dot path of the field that holds the password")
	command.Flags().StringVar(&fallbackPath, "fallback-path", "", "OpenBao path or template to use if the primary path is absent from the catalog")
	return command
}

func runGitCredentialGet(ctx context.Context, identity, path, fallbackPath, field string, stdin io.Reader, stdout, stderr io.Writer) error {
	request, err := readGitCredentialRequest(stdin)
	if err != nil {
		return err
	}

	primaryPath, err := expandGitCredentialPath(path, request["path"])
	if err != nil {
		return err
	}

	reason := grantReason("")
	if reason == "" {
		reason = "git access to " + gitCredentialURL(request)
	}

	opts := options{
		identity: identity, path: primaryPath, reason: reason,
		capabilities: []string{"read"}, timeout: defaultApprovalTimeout,
	}
	if primaryPath != path || fallbackPath != "" {
		opts.beforeRequest = func(ctx context.Context, authorizer *authorizerClient) error {
			return checkCatalog(ctx, authorizer, primaryPath, "%s isn't in the catalog, so this repository has no credential; known: %s")
		}
	}

	data, err := credentials(ctx, opts, stderr)
	if missing, ok := errors.AsType[*catalogPathMissing](err); ok && fallbackPath != "" {
		resolvedFallback, expandErr := expandGitCredentialPath(fallbackPath, request["path"])
		if expandErr != nil {
			return expandErr
		}

		if missing.lists(resolvedFallback) {
			// The catalog already confirmed the fallback role. Still use the
			// normal read and Grant flow for that exact path.
			opts.path = resolvedFallback
			opts.beforeRequest = nil
			data, err = credentials(ctx, opts, stderr)
		}
	}

	if err != nil {
		return err
	}

	value, err := selectValue(data, field)
	if err != nil {
		return err
	}

	password, err := scalar(value)
	if err != nil || password == "" || strings.ContainsAny(password, "\n\x00") {
		return fmt.Errorf("%s at %s is not a usable password", field, opts.path)
	}

	answer := "username=x-access-token\npassword=" + password + "\n"
	if expires, ok := data["expires_at"].(string); ok {
		if at, parseErr := time.Parse(time.RFC3339, expires); parseErr == nil {
			answer += fmt.Sprintf("password_expiry_utc=%d\n", at.Unix())
		}
	}

	_, err = io.WriteString(stdout, answer)
	return err
}

// expandGitCredentialPath leaves literal paths alone and fills {owner} and
// {repo} from the URL's first two path segments, lowercased, without .git.
func expandGitCredentialPath(path, urlPath string) (string, error) {
	owner, repo, err := gitCredentialRepository(urlPath)
	expanded := strings.NewReplacer("{owner}", owner, "{repo}", repo).Replace(path)
	// Invalid URLs yield empty replacements, so any placeholder still changes
	// the path. Only literal paths can ignore the parse error.
	if expanded == path {
		return path, nil
	}

	if err != nil {
		return "", err
	}

	return expanded, nil
}

func gitCredentialRepository(urlPath string) (string, string, error) {
	segments := strings.Split(strings.Trim(urlPath, "/"), "/")
	if len(segments) < 2 || segments[0] == "" || segments[1] == "" {
		return "", "", errors.New("git sent no owner/repo path; set credential.useHttpPath = true for this host")
	}

	owner := strings.ToLower(segments[0])
	repo := strings.ToLower(strings.TrimSuffix(segments[1], ".git"))
	for _, value := range []string{owner, repo} {
		if !gitPathSegment(value) {
			return "", "", fmt.Errorf("unsupported owner or repository name %q", value)
		}
	}

	return owner, repo, nil
}

// gitPathSegment allows the characters GitHub allows in owner and
// repository names, so nothing else reaches the OpenBao path.
func gitPathSegment(value string) bool {
	return value != "" && value != "." && value != ".." &&
		strings.Trim(value, "abcdefghijklmnopqrstuvwxyz0123456789-_.") == ""
}

// readGitCredentialRequest reads git's key=value lines up to a blank line.
func readGitCredentialRequest(stdin io.Reader) (map[string]string, error) {
	request := map[string]string{}
	scanner := bufio.NewScanner(stdin)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			break
		}

		if key, value, ok := strings.Cut(line, "="); ok {
			request[key] = value
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read the credential request: %w", err)
	}

	return request, nil
}

func gitCredentialURL(request map[string]string) string {
	url := request["protocol"] + "://" + request["host"]
	if path := request["path"]; path != "" {
		url += "/" + path
	}

	return url
}
