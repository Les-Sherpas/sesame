package main

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type ecrCall struct{ target, auth, token string }

// fakeECR answers GetAuthorizationToken for ECR (a list of authorization data) or ECR
// Public (one), recording how the call was signed.
func fakeECR(t *testing.T, public bool, token string, c *ecrCall) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.target, c.auth, c.token = r.Header.Get("X-Amz-Target"), r.Header.Get("Authorization"), r.Header.Get("X-Amz-Security-Token")
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		if token == "" {
			w.WriteHeader(400)
			w.Write([]byte(`{"__type":"AccessDeniedException","message":"not authorized"}`))
			return
		}
		if public {
			w.Write([]byte(`{"authorizationData":{"authorizationToken":"` + token + `","expiresAt":1797112800}}`))
			return
		}
		w.Write([]byte(`{"authorizationData":[{"authorizationToken":"` + token + `","expiresAt":1797112800,"proxyEndpoint":"https://226016658082.dkr.ecr.eu-west-3.amazonaws.com"}]}`))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestECRLogin(t *testing.T) {
	token := base64.StdEncoding.EncodeToString([]byte("AWS:pass.word"))
	for _, tc := range []struct {
		name            string
		args            []string
		public          bool
		out             string
		target, signing string
	}{
		{"private", nil, false, "AWS:pass.word\n", "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken", "/eu-west-3/ecr/aws4_request"},
		{"private password only", []string{"--password-only"}, false, "pass.word\n", "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken", "/eu-west-3/ecr/aws4_request"},
		{"public", []string{"--public"}, true, "AWS:pass.word\n", "SpencerFrontendService.GetAuthorizationToken", "/us-east-1/ecr-public/aws4_request"},
		{"public password only", []string{"--public", "--password-only"}, true, "pass.word\n", "SpencerFrontendService.GetAuthorizationToken", "/us-east-1/ecr-public/aws4_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s seen
			var c ecrCall
			env := map[string]string{"SESAME_URL": broker(t, &s).URL, "SESAME_HANDLE": "bh_sesame"}
			env["AWS_ENDPOINT_URL_ECR"] = fakeECR(t, false, token, &c)
			if tc.public {
				env["AWS_ENDPOINT_URL_ECR_PUBLIC"] = fakeECR(t, true, token, &c)
				env["AWS_ENDPOINT_URL_ECR"] = "http://127.0.0.1:1" // must not be called
			}
			code, out, errs := sesame(t, env, append([]string{"ecr-login", "image-push-sesame"}, tc.args...)...)
			if code != 0 || out != tc.out {
				t.Fatalf("code %d out %q err %q", code, out, errs)
			}
			// The broker vended the role, and that session signed the registry call.
			if s.auth != "Bearer bh_sesame" || s.body["role"] != "image-push-sesame" {
				t.Fatalf("broker request auth=%q body=%v", s.auth, s.body)
			}
			if c.target != tc.target || !strings.Contains(c.auth, "Credential=ASIA/") || !strings.Contains(c.auth, tc.signing) || c.token != "t" {
				t.Fatalf("registry call target=%q auth=%q token=%q", c.target, c.auth, c.token)
			}
		})
	}
}

func TestECRLoginErrors(t *testing.T) {
	for name, token := range map[string]string{
		"access denied":   "",
		"not base64":      "%%%",
		"no AWS: prefix":  base64.StdEncoding.EncodeToString([]byte("user:s3cr3t")),
		"empty password":  base64.StdEncoding.EncodeToString([]byte("AWS:")),
		"newline in pass": base64.StdEncoding.EncodeToString([]byte("AWS:s3\ncr3t")),
	} {
		t.Run(name, func(t *testing.T) {
			var s seen
			env := map[string]string{"SESAME_URL": broker(t, &s).URL, "AWS_ENDPOINT_URL_ECR": fakeECR(t, false, token, &ecrCall{})}
			code, out, errs := sesame(t, env, "ecr-login", "image-push-sesame")
			// A malformed token is refused without echoing it.
			if code != 1 || out != "" || errs == "" || strings.Contains(errs, "cr3t") {
				t.Fatalf("code %d out %q err %q", code, out, errs)
			}
		})
	}
	if code, _, _ := sesame(t, map[string]string{"SESAME_URL": "http://127.0.0.1:1"}, "ecr-login"); code != 1 {
		t.Fatal("a missing role must fail")
	}
}
