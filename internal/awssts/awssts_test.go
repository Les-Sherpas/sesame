package awssts

import (
	"context"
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
	}}, nil
}

func TestAssume(t *testing.T) {
	api := &fakeAPI{}
	v := &Vendor{AccountID: "226016658082", Region: "eu-west-3", New: func(material.AWSKey, string) API { return api }}
	role := registry.AWSRole{Name: "apt-publisher", MaxSessionSeconds: 1800}
	for _, tc := range []struct{ asked, want int32 }{{0, 1800}, {7200, 1800}, {100, 900}, {1200, 1200}} {
		c, err := v.Assume(context.Background(), material.AWSKey{AccessKeyID: "AKIA", SecretAccessKey: "k"}, role, "sherpas-api:pr", tc.asked)
		if err != nil {
			t.Fatal(err)
		}
		if got := aws.ToInt32(api.in.DurationSeconds); got != tc.want {
			t.Fatalf("asked %d: duration %d, want %d", tc.asked, got, tc.want)
		}
		if aws.ToString(api.in.RoleArn) != "arn:aws:iam::226016658082:role/sesame/apt-publisher" {
			t.Fatalf("role arn = %s", aws.ToString(api.in.RoleArn))
		}
		if aws.ToString(api.in.RoleSessionName) != "broker-sherpas-api-pr" {
			t.Fatalf("session name = %s", aws.ToString(api.in.RoleSessionName))
		}
		if c.AccessKeyID != "ASIAX" || c.SessionToken != "t" || c.ExpiresAt.IsZero() {
			t.Fatalf("creds = %+v", c)
		}
	}
}
