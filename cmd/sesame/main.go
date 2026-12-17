// Command sesame is the credential broker's client: the same commands on a laptop and in
// a CI step, plus operator-only `sesame admin` and the CI nodes' `sesame proxy`.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/Les-Sherpas/sesame/internal/client"
)

// version and commit are stamped by the release build (-X main.version, -X main.commit).
// `sesame version` prints the version alone: the golden image provisioning compares it.
var version, commit = "dev", "unknown"

const usage = `usage:
  sesame mint <repo> [--perm name=read|write]...
  sesame aws <role> [--export] [--duration seconds]
  sesame ecr-login <role> [--public] [--password-only]
     (AWS:<password> for the role's ECR registry, eu-west-3 or with --public public.ecr.aws;
      --password-only for crane/docker login -u AWS --password-stdin)
  sesame get <static-name>
  sesame apt-sign <key> --release <path> --inrelease <out> --release-gpg <out>
     (mint, aws, ecr-login, get and apt-sign take --break-glass: an operator's step-up, see README)
  sesame whoami
  sesame keygen <private-key-file>
  sesame ls [--registry path]
  sesame registry check <path>
  sesame registry grants <path>     (every client's grants with roles expanded, one sorted line each)
  sesame admin handle issue|revoke <client> [--registry path]
  sesame admin material set <slot> [--registry path]     (value on stdin)
  sesame admin reload [--context name]     (kubectl context of the cluster running the CronJob sesame-material)
  sesame proxy --hostname name [--authkey-file f] [--consume-authkey] [--ephemeral] [--state-dir d] [--listen addr] [--target host:port [--plain]]
  sesame version [--commit]

environment:
  SESAME_URL     broker URL (default: the tailnet name)
  SESAME_HANDLE  a CI repository's handle
  SESAME_AUTH    a workload's proof, with SESAME_URL=https://sesame.sherpas.com:
                 k8s[:<token file>] | github-actions | aws | key:<client>:<private key file>`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	code := run(ctx, os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "mint", "aws", "ecr-login", "get", "apt-sign", "whoami":
		var c *client.Client
		if c, err = client.FromEnv(getenv); err == nil {
			err = brokerCommand(ctx, c, args, getenv, stdout)
		}
	case "keygen":
		err = cmdKeygen(args[1:], stdout)
	case "ls":
		err = cmdLs(args[1:], stdout)
	case "registry":
		err = cmdRegistry(args[1:], stdout)
	case "admin":
		err = cmdAdmin(ctx, args[1:], getenv, stdin, stdout)
	case "proxy":
		err = cmdProxy(ctx, args[1:], stderr)
	case "version":
		if len(args) > 1 && args[1] == "--commit" {
			fmt.Fprintln(stdout, commit)
		} else {
			fmt.Fprintln(stdout, version)
		}
	default:
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "sesame:", err)
		return 1
	}
	return 0
}

func brokerCommand(ctx context.Context, c *client.Client, args []string, getenv func(string) string, stdout io.Writer) error {
	switch args[0] {
	case "mint":
		return cmdMint(ctx, c, args[1:], getenv, stdout)
	case "aws":
		return cmdAWS(ctx, c, args[1:], getenv, stdout)
	case "ecr-login":
		return cmdECRLogin(ctx, c, args[1:], getenv, stdout)
	case "get":
		return cmdGet(ctx, c, args[1:], getenv, stdout)
	case "apt-sign":
		return cmdAptSign(ctx, c, args[1:], getenv, stdout)
	case "whoami":
		return cmdWhoami(ctx, c, stdout)
	default:
		return fmt.Errorf("%s is not a broker command", args[0])
	}
}
