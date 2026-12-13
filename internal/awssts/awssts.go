// Package awssts vends short-lived credentials of the roles under /sesame/,
// assumed as the IAM user sesame (D9).
package awssts

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/registry"
)

type API interface {
	AssumeRole(ctx context.Context, in *sts.AssumeRoleInput, opts ...func(*sts.Options)) (*sts.AssumeRoleOutput, error)
}

type Creds struct {
	AccessKeyID     string    `json:"access_key_id"`
	SecretAccessKey string    `json:"secret_access_key"`
	SessionToken    string    `json:"session_token"`
	ExpiresAt       time.Time `json:"expires_at"`
}

type Vendor struct {
	AccountID string
	Region    string
	New       func(key material.AWSKey, region string) API // nil: the real STS client
}

func RoleARN(account, role string) string {
	return "arn:aws:iam::" + account + ":role/sesame/" + role
}

// Assume returns credentials of role for seconds, clamped to 900..the role's maximum;
// 0 asks for the maximum.
func (v *Vendor) Assume(ctx context.Context, key material.AWSKey, role registry.AWSRole, client string, seconds int32) (*Creds, error) {
	if seconds <= 0 || seconds > role.MaxSessionSeconds {
		seconds = role.MaxSessionSeconds
	}
	seconds = max(seconds, 900)
	newAPI := v.New
	if newAPI == nil {
		newAPI = stsClient
	}
	out, err := newAPI(key, v.Region).AssumeRole(ctx, &sts.AssumeRoleInput{
		RoleArn:         aws.String(RoleARN(v.AccountID, role.Name)),
		RoleSessionName: aws.String(sessionName(client)),
		DurationSeconds: aws.Int32(seconds),
	})
	if err != nil {
		return nil, fmt.Errorf("sts AssumeRole %s: %w", role.Name, err)
	}
	c := out.Credentials
	return &Creds{
		AccessKeyID:     aws.ToString(c.AccessKeyId),
		SecretAccessKey: aws.ToString(c.SecretAccessKey),
		SessionToken:    aws.ToString(c.SessionToken),
		ExpiresAt:       aws.ToTime(c.Expiration),
	}, nil
}

func stsClient(key material.AWSKey, region string) API {
	return sts.New(sts.Options{
		Region:      region,
		Credentials: credentials.NewStaticCredentialsProvider(key.AccessKeyID, key.SecretAccessKey, ""),
	})
}

// sessionName shows up in CloudTrail as the assumed role's session: it names the client.
func sessionName(client string) string {
	s := "broker-" + strings.ReplaceAll(client, ":", "-")
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}
