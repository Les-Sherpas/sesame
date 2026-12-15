package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/aws/aws-sdk-go-v2/service/ecrpublic"

	"github.com/Les-Sherpas/sesame/internal/client"
)

// The private registry is in eu-west-3; ECR Public serves its tokens from us-east-1 only.
const (
	ecrRegion       = "eu-west-3"
	ecrPublicRegion = "us-east-1"
)

// cmdECRLogin exchanges a role's broker credentials for an ECR registry password. It prints
// AWS:<password>, the user:password line Argo CD Image Updater's `ext:` credentials expect,
// or the password alone with --password-only, for `crane auth login -u AWS --password-stdin`.
// AWS_ENDPOINT_URL_ECR and AWS_ENDPOINT_URL_ECR_PUBLIC, the SDKs' own endpoint overrides,
// point it elsewhere (tests).
func cmdECRLogin(ctx context.Context, c *client.Client, args []string, getenv func(string) string, stdout io.Writer) error {
	role, rest, err := positional(args, "<role>")
	if err != nil {
		return err
	}
	fs := flags("ecr-login")
	public := fs.Bool("public", false, "a token for public.ecr.aws (ECR Public, us-east-1) instead of the private registry")
	passwordOnly := fs.Bool("password-only", false, "print the password alone, for --password-stdin")
	bg := breakGlass(fs)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	stepUp(c, *bg, getenv)
	// The credentials sign one call: the shortest session the broker vends is enough, and
	// the registry password they buy lasts 12 hours whatever their own lifetime.
	creds, err := c.AWSCreds(ctx, role, 900)
	if err != nil {
		return err
	}
	cfg := aws.Config{
		Credentials: credentials.NewStaticCredentialsProvider(creds.AccessKeyID, creds.SecretAccessKey, creds.SessionToken),
	}
	var token string
	if *public {
		cfg.Region = ecrPublicRegion
		out, err := ecrpublic.NewFromConfig(cfg, func(o *ecrpublic.Options) {
			if e := getenv("AWS_ENDPOINT_URL_ECR_PUBLIC"); e != "" {
				o.BaseEndpoint = aws.String(e)
			}
		}).GetAuthorizationToken(ctx, &ecrpublic.GetAuthorizationTokenInput{})
		if err != nil {
			return fmt.Errorf("ecr-public GetAuthorizationToken as %s: %w", role, err)
		}
		if out.AuthorizationData == nil {
			return errors.New("ecr-public GetAuthorizationToken returned no authorization data")
		}
		token = aws.ToString(out.AuthorizationData.AuthorizationToken)
	} else {
		cfg.Region = ecrRegion
		out, err := ecr.NewFromConfig(cfg, func(o *ecr.Options) {
			if e := getenv("AWS_ENDPOINT_URL_ECR"); e != "" {
				o.BaseEndpoint = aws.String(e)
			}
		}).GetAuthorizationToken(ctx, &ecr.GetAuthorizationTokenInput{})
		if err != nil {
			return fmt.Errorf("ecr GetAuthorizationToken as %s: %w", role, err)
		}
		if len(out.AuthorizationData) == 0 {
			return errors.New("ecr GetAuthorizationToken returned no authorization data")
		}
		token = aws.ToString(out.AuthorizationData[0].AuthorizationToken)
	}
	// The token is base64 of AWS:<password>; the password itself is never echoed in an error.
	raw, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		return errors.New("the registry token is not base64")
	}
	password, ok := strings.CutPrefix(string(raw), "AWS:")
	if !ok || password == "" || strings.ContainsAny(password, "\r\n") {
		return errors.New("the registry token is not AWS:<password>")
	}
	if *passwordOnly {
		_, err = fmt.Fprintln(stdout, password)
	} else {
		_, err = fmt.Fprintln(stdout, "AWS:"+password)
	}
	return err
}
