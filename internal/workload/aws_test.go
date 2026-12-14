package workload

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

// fakeSTS answers GetCallerIdentity with arn, or with status when it is set.
type fakeSTS struct {
	arn    string
	status int
	calls  int
	got    *http.Request
	body   string
}

func (f *fakeSTS) RoundTrip(r *http.Request) (*http.Response, error) {
	f.calls++
	f.got = r
	b, _ := io.ReadAll(r.Body)
	f.body = string(b)
	if f.status != 0 {
		return &http.Response{StatusCode: f.status, Body: io.NopCloser(strings.NewReader(`<ErrorResponse><Error><Code>SignatureDoesNotMatch</Code></Error></ErrorResponse>`)), Header: http.Header{}}, nil
	}
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(
		`<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>` + f.arn +
			`</Arn><UserId>AROA:s</UserId><Account>226016658082</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`))}, nil
}

func (f *fixture) signed(edit func(*SignedRequest)) SignedRequest {
	sr := SignedRequest{
		URL:  "https://sts.eu-west-3.amazonaws.com/",
		Body: STSBody,
		Headers: map[string][]string{
			"Content-Type":      {"application/x-www-form-urlencoded; charset=utf-8"},
			"X-Amz-Date":        {f.now.Add(-time.Minute).UTC().Format("20060102T150405Z")},
			"X-Sesame-Audience": {aud},
			"Authorization":     {"AWS4-HMAC-SHA256 Credential=ASIAX/20270110/eu-west-3/sts/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-sesame-audience, Signature=00ff"},
		},
	}
	if edit != nil {
		edit(&sr)
	}
	return sr
}

func encode(sr SignedRequest) string {
	b, _ := json.Marshal(sr)
	return AWSScheme + " " + base64.RawURLEncoding.EncodeToString(b)
}

func TestAWSProof(t *testing.T) {
	f := newFixture(t)
	sts := &fakeSTS{arn: "arn:aws:sts::226016658082:assumed-role/report-lambda/1700000000"}
	f.v.STS = &http.Client{Transport: sts}

	c, id, err := f.resolve(encode(f.signed(nil)))
	if err != nil || c.Name != "report-lambda" {
		t.Fatalf("got %v, %v", c, err)
	}
	if id != (Identity{Auth: AuthAWS, Issuer: "sts.eu-west-3.amazonaws.com", Subject: sts.arn}) {
		t.Fatalf("identity = %+v", id)
	}
	if sts.got.URL.String() != "https://sts.eu-west-3.amazonaws.com/" || sts.got.Method != http.MethodPost || sts.body != STSBody ||
		sts.got.Header.Get("Authorization") == "" || sts.got.Header.Get(AudienceHeader) != aud {
		t.Fatalf("forwarded %s %s %q %v", sts.got.Method, sts.got.URL, sts.body, sts.got.Header)
	}

	refused := map[string]SignedRequest{
		"foreign host":           f.signed(func(s *SignedRequest) { s.URL = "https://sts.evil.example/" }),
		"look-alike host":        f.signed(func(s *SignedRequest) { s.URL = "https://sts.amazonaws.com.evil.example/" }),
		"http":                   f.signed(func(s *SignedRequest) { s.URL = "http://sts.amazonaws.com/" }),
		"query":                  f.signed(func(s *SignedRequest) { s.URL = "https://sts.amazonaws.com/?Action=GetCallerIdentity" }),
		"credentials in the url": f.signed(func(s *SignedRequest) { s.URL = "https://a:b@sts.amazonaws.com/" }),
		"another action":         f.signed(func(s *SignedRequest) { s.Body = "Action=AssumeRole&Version=2011-06-15" }),
		"no audience":            f.signed(func(s *SignedRequest) { delete(s.Headers, "X-Sesame-Audience") }),
		"wrong audience":         f.signed(func(s *SignedRequest) { s.Headers["X-Sesame-Audience"] = []string{"https://other.example"} }),
		"two audiences":          f.signed(func(s *SignedRequest) { s.Headers["X-Sesame-Audience"] = []string{aud, aud} }),
		"audience not signed": f.signed(func(s *SignedRequest) {
			s.Headers["Authorization"] = []string{"AWS4-HMAC-SHA256 Credential=A/x, SignedHeaders=content-type;host;x-amz-date, Signature=00"}
		}),
		"host not signed": f.signed(func(s *SignedRequest) {
			s.Headers["Authorization"] = []string{"AWS4-HMAC-SHA256 Credential=A/x, SignedHeaders=x-amz-date;x-sesame-audience, Signature=00"}
		}),
		"not SigV4": f.signed(func(s *SignedRequest) { s.Headers["Authorization"] = []string{"Bearer x"} }),
		"signed six minutes ago": f.signed(func(s *SignedRequest) {
			s.Headers["X-Amz-Date"] = []string{f.now.Add(-6 * time.Minute).Format("20060102T150405Z")}
		}),
		"signed six minutes ahead": f.signed(func(s *SignedRequest) {
			s.Headers["X-Amz-Date"] = []string{f.now.Add(6 * time.Minute).Format("20060102T150405Z")}
		}),
		"no date": f.signed(func(s *SignedRequest) { delete(s.Headers, "X-Amz-Date") }),
	}
	for name, sr := range refused {
		t.Run(name, func(t *testing.T) {
			before := sts.calls
			if _, _, err := f.resolve(encode(sr)); status(err) != 401 {
				t.Fatalf("err = %v, want 401", err)
			}
			if sts.calls != before {
				t.Fatal("a refused request must not reach STS")
			}
		})
	}

	for name, auth := range map[string]string{
		"not base64":    AWSScheme + " !!!",
		"unknown field": AWSScheme + " " + base64.RawURLEncoding.EncodeToString([]byte(`{"url":"x","extra":1}`)),
	} {
		if _, _, err := f.resolve(auth); status(err) != 401 {
			t.Fatalf("%s: err = %v, want 401", name, err)
		}
	}

	sts.status = http.StatusForbidden
	if _, _, err := f.resolve(encode(f.signed(nil))); status(err) != 401 || !strings.Contains(err.Error(), "SignatureDoesNotMatch") {
		t.Fatalf("STS refusal: err = %v, want 401 naming the STS error", err)
	}
	sts.status, sts.arn = 0, "arn:aws:sts::226016658082:assumed-role/other-role/s"
	if _, id, err := f.resolve(encode(f.signed(nil))); status(err) != 401 || id.Subject != sts.arn || !strings.Contains(err.Error(), "no workload federates") {
		t.Fatalf("unknown role: %+v, %v, want 401", id, err)
	}
}

// Over the global limit, a well-formed signed request is refused before it is sent: an
// internet caller cannot make the broker call STS at will.
func TestAWSProofLimitRefusesWithoutCallingSTS(t *testing.T) {
	f := newFixture(t)
	sts := &fakeSTS{arn: "arn:aws:sts::226016658082:assumed-role/report-lambda/1700000000"}
	f.v.STS = &http.Client{Transport: sts}
	f.v.STSLimit = rate.NewLimiter(0, 1)
	if c, _, err := f.resolve(encode(f.signed(nil))); err != nil || c.Name != "report-lambda" || sts.calls != 1 {
		t.Fatalf("within the limit: %v, %v, calls %d", c, err, sts.calls)
	}
	_, _, err := f.resolve(encode(f.signed(nil)))
	if status(err) != 401 || !strings.Contains(err.Error(), "rate limited") || sts.calls != 1 {
		t.Fatalf("over the limit: %v, calls %d", err, sts.calls)
	}
}

func TestPrincipalARN(t *testing.T) {
	for arn, want := range map[string]string{
		"arn:aws:sts::226016658082:assumed-role/report-lambda/s": "arn:aws:iam::226016658082:role/report-lambda",
		"arn:aws:iam::226016658082:user/loup":                    "arn:aws:iam::226016658082:user/loup",
		"arn:aws:sts::226016658082:federated-user/x":             "",
		"arn:aws:iam::226016658082:root":                         "",
	} {
		if got, _ := principalARN(arn); got != want {
			t.Errorf("principalARN(%q) = %q, want %q", arn, got, want)
		}
	}
}
