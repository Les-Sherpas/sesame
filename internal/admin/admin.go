// Package admin is the operator side of the broker (D6): it writes handles and root
// material to SSM, handles to Woodpecker, and starts the writer that rewrites the
// broker's mounted Secret: the CronJob sesame-material on GKE, and the SSM association
// on k3s while it exists. The broker itself never writes anything.
package admin

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"

	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/registry"
)

const (
	Prefix      = "/sherpas/sesame/"
	Association = "sherpas-apps-create-sesame-secrets"
	Owner       = "Les-Sherpas"
	// DefaultKMSKeyID encrypts every parameter under Prefix. PutParameter without a
	// KeyId re-encrypts an overwritten SecureString under aws/ssm, which every role
	// with ssm:GetParameter in the account can decrypt.
	DefaultKMSKeyID = "alias/sherpas-sesame"
)

var fixedSlots = []string{"app/pem", "aws/key", "headscale/broker", "headscale/woodpecker-hosts", "headscale/woodpecker-vms"}

type SSM interface {
	PutParameter(ctx context.Context, in *ssm.PutParameterInput, opts ...func(*ssm.Options)) (*ssm.PutParameterOutput, error)
	ListAssociations(ctx context.Context, in *ssm.ListAssociationsInput, opts ...func(*ssm.Options)) (*ssm.ListAssociationsOutput, error)
	StartAssociationsOnce(ctx context.Context, in *ssm.StartAssociationsOnceInput, opts ...func(*ssm.Options)) (*ssm.StartAssociationsOnceOutput, error)
}

type Admin struct {
	SSM      SSM
	Kube     Kube
	WP       *Woodpecker
	Registry *registry.Registry
	Rand     io.Reader
	Out      io.Writer
	// KMSKeyID is the KeyId of every PutParameter; put refuses to write without one.
	KMSKeyID string
}

func HandleParam(client string) string { return Prefix + "handles/" + registry.SSMName(client) }

func (a *Admin) ciClient(name string) (*registry.Client, error) {
	c, ok := a.Registry.Client(name)
	if !ok || !c.IsCI() {
		return nil, fmt.Errorf("%q is not a CI client of the registry", name)
	}
	return c, nil
}

// IssueHandle generates a new handle for a CI client (rotating any previous one): its
// SHA-256 goes to SSM, the handle itself to the repository's Woodpecker secret, scoped to
// the client's handle_events. The Woodpecker repository is resolved before any write, so
// a lookup failure leaves the working handle in place.
func (a *Admin) IssueHandle(ctx context.Context, name string) error {
	c, err := a.ciClient(name)
	if err != nil {
		return err
	}
	repo := Owner + "/" + registry.RepoOf(name)
	id, err := a.WP.RepoID(ctx, repo)
	if err != nil {
		return err
	}
	raw := make([]byte, 32)
	if _, err := io.ReadFull(a.Rand, raw); err != nil {
		return err
	}
	handle := "bh_" + base64.RawURLEncoding.EncodeToString(raw)
	if err := a.put(ctx, HandleParam(name), "sha256:"+material.HashHandle(handle), ""); err != nil {
		return err
	}
	secret := Secret{Name: c.WoodpeckerSecret(), Value: handle, Events: c.HandleEvents, Images: []string{}}
	if err := a.WP.UpsertSecret(ctx, id, secret); err != nil {
		return fmt.Errorf("SSM holds a new hash for %s that no pipeline has, and the next reload breaks its current handle: re-run `sesame admin handle issue %s`: %w", name, name, err)
	}
	fmt.Fprintf(a.Out, "issued %s: Woodpecker secret %s on %s, events %v\n", name, secret.Name, repo, c.HandleEvents)
	return a.Reload(ctx)
}

// RevokeHandle puts the placeholder back in SSM (Terraform owns the parameter, so it is
// never deleted) and reloads the broker first: the handle is refused within 2 minutes
// even when Woodpecker is unreachable or the repository is gone. The Woodpecker secret is
// deleted last; every failure after the placeholder is returned, joined.
func (a *Admin) RevokeHandle(ctx context.Context, name string) error {
	c, err := a.ciClient(name)
	if err != nil {
		return err
	}
	if err := a.put(ctx, HandleParam(name), material.Placeholder, ""); err != nil {
		return err
	}
	var errs []error
	if err := a.Reload(ctx); err != nil {
		errs = append(errs, fmt.Errorf("reload (re-run `sesame admin reload`): %w", err))
	}
	repo := Owner + "/" + registry.RepoOf(name)
	if id, err := a.WP.RepoID(ctx, repo); err != nil {
		errs = append(errs, err)
	} else if found, err := a.WP.DeleteSecret(ctx, id, c.WoodpeckerSecret()); err != nil {
		errs = append(errs, err)
	} else if found {
		fmt.Fprintf(a.Out, "revoked %s: Woodpecker secret %s deleted on %s\n", name, c.WoodpeckerSecret(), repo)
	} else {
		fmt.Fprintf(a.Out, "revoked %s: Woodpecker has no secret %s on %s it lets this token delete (already gone, or the token lacks push)\n", name, c.WoodpeckerSecret(), repo)
	}
	if len(errs) > 0 {
		return fmt.Errorf("revoke %s: SSM holds the placeholder, but: %w", name, errors.Join(errs...))
	}
	return nil
}

// SetMaterial stores root material: slot is static/<name> or one of fixedSlots.
func (a *Admin) SetMaterial(ctx context.Context, slot string, value []byte) error {
	tier, err := a.checkSlot(slot, value)
	if err != nil {
		return err
	}
	if err := a.put(ctx, Prefix+slot, string(value), tier); err != nil {
		return err
	}
	fmt.Fprintf(a.Out, "set %s%s (%d bytes)\n", Prefix, slot, len(value))
	return a.Reload(ctx)
}

func (a *Admin) checkSlot(slot string, value []byte) (types.ParameterTier, error) {
	if len(bytes.TrimSpace(value)) == 0 {
		return "", errors.New("empty value on stdin")
	}
	if name, ok := strings.CutPrefix(slot, "static/"); ok {
		if _, ok := a.Registry.Static(name); !ok {
			return "", fmt.Errorf("static secret %q is not in the registry", name)
		}
		return types.ParameterTierAdvanced, nil
	}
	if !slices.Contains(fixedSlots, slot) {
		return "", fmt.Errorf("slot %q: want static/<name> or one of %v", slot, fixedSlots)
	}
	switch slot {
	case "app/pem":
		// The broker's own parser: a key it cannot sign with would fail its reload.
		if _, err := material.ParseRSA(value); err != nil {
			return "", fmt.Errorf("app/pem: %w", err)
		}
	case "aws/key":
		var k material.AWSKey
		if json.Unmarshal(value, &k) != nil || k.AccessKeyID == "" || k.SecretAccessKey == "" {
			return "", errors.New(`aws/key: want {"access_key_id":…,"secret_access_key":…}`)
		}
	}
	return "", nil
}

func (a *Admin) put(ctx context.Context, name, value string, tier types.ParameterTier) error {
	if a.KMSKeyID == "" {
		return fmt.Errorf("ssm put %s: no KMS key id: the parameter would be re-encrypted under aws/ssm", name)
	}
	in := &ssm.PutParameterInput{
		Name: aws.String(name), Value: aws.String(value), Overwrite: aws.Bool(true),
		Type: types.ParameterTypeSecureString, KeyId: aws.String(a.KMSKeyID),
	}
	if tier != "" {
		in.Tier = tier
	}
	if _, err := a.SSM.PutParameter(ctx, in); err != nil {
		return fmt.Errorf("ssm put %s: %w", name, err)
	}
	return nil
}

// Reload rewrites the broker's mounted Secret. On GKE it creates a Job from the CronJob
// sesame-material and waits for it; on k3s it starts the SSM association, for as long as
// that exists (the cut-over to GKE removes it). Both run when both exist, so the reload
// reaches whichever broker is live. The broker picks the change up within about two
// minutes (kubelet sync + 5 s poll).
func (a *Admin) Reload(ctx context.Context) error {
	var errs []error
	job, err := a.startMaterialJob(ctx)
	if err != nil {
		errs = append(errs, fmt.Errorf("gke: %w", err))
	}
	assoc, err := a.startAssociation(ctx)
	if err != nil {
		errs = append(errs, fmt.Errorf("k3s: %w", err))
	} else if assoc != "" {
		fmt.Fprintf(a.Out, "reload started on k3s (association %s): the broker serves the change within about 2 minutes\n", assoc)
	}
	if job != "" {
		fmt.Fprintf(a.Out, "reload started on GKE (job %s/%s), waiting for it\n", MaterialNamespace, job)
		if line, err := a.waitMaterialJob(ctx, job); err != nil {
			errs = append(errs, fmt.Errorf("gke: %w", err))
		} else {
			fmt.Fprintf(a.Out, "reload done on GKE: %s\nthe broker serves the change within about 2 minutes\n", line)
		}
	}
	if len(errs) == 0 && job == "" && assoc == "" {
		return fmt.Errorf("nothing to reload: no CronJob %s/%s on the cluster and no SSM association %s", MaterialNamespace, MaterialCronJob, Association)
	}
	return errors.Join(errs...)
}

// startAssociation starts the k3s association and returns its id, or "" when it is gone.
func (a *Admin) startAssociation(ctx context.Context) (string, error) {
	out, err := a.SSM.ListAssociations(ctx, &ssm.ListAssociationsInput{
		AssociationFilterList: []types.AssociationFilter{{Key: types.AssociationFilterKeyName, Value: aws.String(Association)}},
	})
	if err != nil {
		return "", fmt.Errorf("ssm list-associations: %w", err)
	}
	switch len(out.Associations) {
	case 0:
		return "", nil
	case 1:
	default:
		return "", fmt.Errorf("want at most one association named %s, found %d", Association, len(out.Associations))
	}
	id := aws.ToString(out.Associations[0].AssociationId)
	if _, err := a.SSM.StartAssociationsOnce(ctx, &ssm.StartAssociationsOnceInput{AssociationIds: []string{id}}); err != nil {
		return "", fmt.Errorf("ssm start-associations-once: %w", err)
	}
	return id, nil
}
