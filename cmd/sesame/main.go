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

var version = "dev"

const usage = `usage:
  sesame mint <repo> [--perm name=read|write]...
  sesame aws <role> [--export] [--duration seconds]
  sesame get <static-name>
  sesame whoami
  sesame keygen <private-key-file>
  sesame ls [--registry path]
  sesame registry check <path>
  sesame admin handle issue|revoke <client> [--registry path]
  sesame admin material set <slot> [--registry path]     (value on stdin)
  sesame admin reload
  sesame proxy --hostname name [--authkey-file f] [--consume-authkey] [--ephemeral] [--state-dir d] [--listen addr]
  sesame version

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
	case "mint", "aws", "get", "whoami":
		var c *client.Client
		if c, err = client.FromEnv(getenv); err == nil {
			err = brokerCommand(ctx, c, args, stdout)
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
		fmt.Fprintln(stdout, version)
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

func brokerCommand(ctx context.Context, c *client.Client, args []string, stdout io.Writer) error {
	switch args[0] {
	case "mint":
		return cmdMint(ctx, c, args[1:], stdout)
	case "aws":
		return cmdAWS(ctx, c, args[1:], stdout)
	case "get":
		return cmdGet(ctx, c, args[1:], stdout)
	default:
		return cmdWhoami(ctx, c, stdout)
	}
}
