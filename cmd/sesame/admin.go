package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ssm"

	"github.com/Les-Sherpas/sesame/internal/admin"
	"github.com/Les-Sherpas/sesame/internal/registry"
)

const adminUsage = `usage:
  sesame admin handle issue <client>     [--registry path]   WOODPECKER_TOKEN required
  sesame admin handle revoke <client>    [--registry path]   WOODPECKER_TOKEN required
  sesame admin material set <slot>       [--registry path]   value on stdin; slot = static/<name> | app/pem | aws/key | headscale/broker | headscale/woodpecker-hosts | headscale/woodpecker-vms
  sesame admin reload                    [--context name]
Every write is encrypted under --kms-key-id (default $SESAME_KMS_KEY_ID, else alias/sherpas-sesame).
AWS access comes from the operator's default AWS configuration (AdminAccessRole), region eu-west-3.
Every write reloads the broker: kubectl creates a Job from the CronJob sesame-material/sesame-material
in --context (default gke_sherpas-raw_europe-west1_dagster-cluster) and waits for it, and the k3s SSM
association sherpas-apps-create-sesame-secrets is started for as long as it exists.`

func cmdAdmin(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout io.Writer) error {
	var words []string
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		words, args = append(words, args[0]), args[1:]
	}
	fs := flag.NewFlagSet("admin", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	regPath := fs.String("registry", "machine-credentials.yaml", "registry file")
	kmsKeyID := admin.DefaultKMSKeyID
	if v := getenv("SESAME_KMS_KEY_ID"); v != "" {
		kmsKeyID = v
	}
	fs.StringVar(&kmsKeyID, "kms-key-id", kmsKeyID, "KMS key of every SSM write")
	kubeContext := fs.String("context", admin.DefaultKubeContext, "kubectl context of the cluster running the CronJob sesame-material")
	if err := fs.Parse(args); err != nil {
		return err
	}
	build := func(withRegistry, withWoodpecker bool) (*admin.Admin, error) {
		cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion("eu-west-3"))
		if err != nil {
			return nil, err
		}
		a := &admin.Admin{
			SSM: ssm.NewFromConfig(cfg), Kube: admin.Kubectl{Context: *kubeContext},
			Rand: rand.Reader, Out: stdout, KMSKeyID: kmsKeyID,
		}
		if withRegistry {
			if a.Registry, err = registry.Load(*regPath); err != nil {
				return nil, err
			}
		}
		if withWoodpecker {
			token := getenv("WOODPECKER_TOKEN")
			if token == "" {
				return nil, errors.New("WOODPECKER_TOKEN is not set: a Woodpecker admin API token (ci.sherpas.com, User settings > CLI & API)")
			}
			server := getenv("WOODPECKER_SERVER")
			if server == "" {
				server = "https://ci.sherpas.com"
			}
			a.WP = &admin.Woodpecker{BaseURL: strings.TrimRight(server, "/"), Token: token, HTTP: &http.Client{Timeout: 30 * time.Second}}
		}
		return a, nil
	}
	switch {
	case len(words) == 3 && words[0] == "handle" && (words[1] == "issue" || words[1] == "revoke"):
		a, err := build(true, true)
		if err != nil {
			return err
		}
		if words[1] == "issue" {
			return a.IssueHandle(ctx, words[2])
		}
		return a.RevokeHandle(ctx, words[2])
	case len(words) == 3 && words[0] == "material" && words[1] == "set":
		a, err := build(true, false)
		if err != nil {
			return err
		}
		value, err := io.ReadAll(io.LimitReader(stdin, 64<<10))
		if err != nil {
			return err
		}
		return a.SetMaterial(ctx, words[2], trimNewline(value))
	case len(words) == 1 && words[0] == "reload":
		a, err := build(false, false)
		if err != nil {
			return err
		}
		return a.Reload(ctx)
	}
	return errors.New(adminUsage)
}

// trimNewline drops the one line ending a shell pipe or a paste adds; a PEM keeps its
// inner newlines.
func trimNewline(b []byte) []byte {
	b = bytes.TrimSuffix(b, []byte("\n"))
	return bytes.TrimSuffix(b, []byte("\r"))
}
