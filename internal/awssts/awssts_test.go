package awssts

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/aws-sdk-go-v2/service/sts/types"

	"github.com/Les-Sherpas/sesame/internal/material"
	"github.com/Les-Sherpas/sesame/internal/registry"
)

type fakeAPI struct{ in *sts.AssumeRoleInput }

func (f *fakeAPI) AssumeRole(_ context.Context, in *sts.AssumeRoleInput, _ ...func(*sts.Options)) (*sts.AssumeRoleOutput, error) {
	f.in = in
	exp := time.Date(2026, 12, 12, 11, 0, 0, 0, time.UTC)
	return &sts.AssumeRoleOutput{Credentials: &types.Credentials{
		AccessKeyId: aws.String("ASIAX"), SecretAccessKey: aws.String("s"), SessionToken: aws.String("t"), Expiration: &exp,
	}, AssumedRoleUser: &types.AssumedRoleUser{AssumedRoleId: aws.String("AROAX:session")}}, nil
}

func TestAssume(t *testing.T) {
	api := &fakeAPI{}
	v := &Vendor{AccountID: "226016658082", Region: "eu-west-3", New: func(material.AWSKey, string) API { return api }}
	role := registry.AWSRole{Name: "apt-publisher", MaxSessionSeconds: 1800}
	for _, tc := range []struct{ asked, want int32 }{{0, 1800}, {900, 900}, {1200, 1200}, {1800, 1800}} {
		c, err := v.Assume(context.Background(), material.AWSKey{AccessKeyID: "AKIA", SecretAccessKey: "k"}, role, "sherpas-api:pr", tc.asked, "0123456789abcdef")
		if err != nil {
			t.Fatal(err)
		}
		if got := aws.ToInt32(api.in.DurationSeconds); got != tc.want {
			t.Fatalf("asked %d: duration %d, want %d", tc.asked, got, tc.want)
		}
		if aws.ToString(api.in.RoleArn) != "arn:aws:iam::226016658082:role/sesame/apt-publisher" {
			t.Fatalf("role arn = %s", aws.ToString(api.in.RoleArn))
		}
		if aws.ToString(api.in.RoleSessionName) != "broker-sherpas-api-pr-01234567" {
			t.Fatalf("session name = %s", aws.ToString(api.in.RoleSessionName))
		}
		if api.in.SourceIdentity != nil {
			t.Fatalf("source identity set without SourceIdentity: %s", aws.ToString(api.in.SourceIdentity))
		}
		if c.AccessKeyID != "ASIAX" || c.SessionToken != "t" || c.ExpiresAt.IsZero() || c.AssumedRoleID != "AROAX:session" {
			t.Fatalf("creds = %+v", c)
		}
	}
}

// Out-of-range durations are refused, never narrowed (CODE-14): the role is not assumed.
func TestAssumeRefusesDuration(t *testing.T) {
	api := &fakeAPI{}
	v := &Vendor{AccountID: "1", Region: "eu-west-3", New: func(material.AWSKey, string) API { return api }}
	role := registry.AWSRole{Name: "apt-publisher", MaxSessionSeconds: 1800}
	for _, asked := range []int32{-1, 100, 899, 1801, 7200} {
		if _, err := v.Assume(context.Background(), material.AWSKey{}, role, "c", asked, "r"); err == nil || api.in != nil {
			t.Fatalf("asked %d: err %v, assumed %v", asked, err, api.in != nil)
		}
	}
}

func TestSourceIdentityAndLongNames(t *testing.T) {
	api := &fakeAPI{}
	v := &Vendor{AccountID: "1", Region: "eu-west-3", SourceIdentity: true, New: func(material.AWSKey, string) API { return api }}
	role := registry.AWSRole{Name: "r", MaxSessionSeconds: 3600}
	long := strings.Repeat("a", 70) + ":pr"
	if _, err := v.Assume(context.Background(), material.AWSKey{}, role, long, 0, "0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	if got := aws.ToString(api.in.SourceIdentity); got != strings.Repeat("a", 64) {
		t.Fatalf("source identity = %s", got)
	}
	if got := aws.ToString(api.in.RoleSessionName); len(got) > 64 || !strings.HasSuffix(got, "-01234567") {
		t.Fatalf("session name = %s (%d)", got, len(got))
	}
	v.Assume(context.Background(), material.AWSKey{}, role, "flock:pr", 0, "r")
	if got := aws.ToString(api.in.SourceIdentity); got != "flock.pr" {
		t.Fatalf("source identity = %s", got)
	}
	// STS refuses a source identity under two characters.
	v.Assume(context.Background(), material.AWSKey{}, role, "a", 0, "r")
	if got := aws.ToString(api.in.SourceIdentity); got != "a_" {
		t.Fatalf("source identity = %s", got)
	}
}
