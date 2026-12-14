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
	// AssumedRoleID ties the grant to CloudTrail; the broker logs it, the caller does not get it.
	AssumedRoleID string `json:"-"`
}

type Vendor struct {
	AccountID string
	Region    string
	New       func(key material.AWSKey, region string) API // nil: the real STS client
	// SourceIdentity sets the client's name as the session's source identity, which
	// CloudTrail carries through every role chained from it. AssumeRole then needs
	// sts:SetSourceIdentity in the role's trust policy and the sesame user's policy.
	SourceIdentity bool
}

// ValidDuration says whether seconds is a session length the broker grants for role:
// 0 (the role's maximum) or 900..the maximum. Anything else is refused, not narrowed.
func ValidDuration(role registry.AWSRole, seconds int32) bool {
	return seconds == 0 || (seconds >= 900 && seconds <= role.MaxSessionSeconds)
}

func RoleARN(account, role string) string {
	return "arn:aws:iam::" + account + ":role/sesame/" + role
}

// Assume returns credentials of role for seconds (ValidDuration; 0 is the role's
// maximum), in a session named after the client and the request.
func (v *Vendor) Assume(ctx context.Context, key material.AWSKey, role registry.AWSRole, client string, seconds int32, requestID string) (*Creds, error) {
	if !ValidDuration(role, seconds) {
		return nil, fmt.Errorf("duration %d s is outside 900..%d", seconds, role.MaxSessionSeconds)
	}
	if seconds == 0 {
		seconds = role.MaxSessionSeconds
	}
	newAPI := v.New
	if newAPI == nil {
		newAPI = stsClient
	}
	in := &sts.AssumeRoleInput{
		RoleArn:         aws.String(RoleARN(v.AccountID, role.Name)),
		RoleSessionName: aws.String(sessionName(client, requestID)),
		DurationSeconds: aws.Int32(seconds),
	}
	if v.SourceIdentity {
		in.SourceIdentity = aws.String(sourceIdentity(client))
	}
	out, err := newAPI(key, v.Region).AssumeRole(ctx, in)
	if err != nil {
		return nil, fmt.Errorf("sts AssumeRole %s: %w", role.Name, err)
	}
	c := out.Credentials
	creds := &Creds{
		AccessKeyID:     aws.ToString(c.AccessKeyId),
		SecretAccessKey: aws.ToString(c.SecretAccessKey),
		SessionToken:    aws.ToString(c.SessionToken),
		ExpiresAt:       aws.ToTime(c.Expiration),
	}
	if out.AssumedRoleUser != nil {
		creds.AssumedRoleID = aws.ToString(out.AssumedRoleUser.AssumedRoleId)
	}
	return creds, nil
}

func stsClient(key material.AWSKey, region string) API {
	return sts.New(sts.Options{
		Region:      region,
		Credentials: credentials.NewStaticCredentialsProvider(key.AccessKeyID, key.SecretAccessKey, ""),
	})
}

// sessionName shows up in CloudTrail as the assumed role's session: broker-<client>-<the
// first 8 characters of the request ID>, which is in the grant's audit line. Two clients
// whose names differ only by ':' and '-' still get different sessions.
func sessionName(client, requestID string) string {
	s := "broker-" + strings.ReplaceAll(client, ":", "-")
	s = s[:min(len(s), 55)]
	return s + "-" + requestID[:min(len(requestID), 8)]
}

// sourceIdentity is the client's name in the alphabet STS accepts ([\w+=,.@-], 2..64):
// ':' becomes '.', and a one-character name gets '_', which no client name holds.
func sourceIdentity(client string) string {
	s := strings.ReplaceAll(client, ":", ".")
	if len(s) < 2 {
		s += "_"
	}
	return s[:min(len(s), 64)]
}
