package workload

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Les-Sherpas/sesame/internal/registry"
)

const (
	// STSBody is the one request a caller may sign for the broker.
	STSBody = "Action=GetCallerIdentity&Version=2011-06-15"
	// AudienceHeader binds a signed request to this broker: it must be signed and name
	// the broker's public URL, so a request signed for another service is useless here.
	AudienceHeader = "X-Sesame-Audience"
	amzDate        = "20060102T150405Z"
	maxSigningSkew = 5 * time.Minute
)

var (
	stsHost     = regexp.MustCompile(`^sts(\.[a-z]{2}(-[a-z]+)+-[0-9])?\.amazonaws\.com$`)
	assumedRole = regexp.MustCompile(`^arn:aws:sts::([0-9]{12}):assumed-role/([A-Za-z0-9+=,.@_-]+)/[^/]+$`)
	iamUser     = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:user/[A-Za-z0-9+=,.@_-]+$`)
)

// SignedRequest is a GetCallerIdentity request its caller signed with SigV4 and did not
// send. The broker sends it: STS checks the signature and names the caller.
type SignedRequest struct {
	URL     string              `json:"url"`
	Headers map[string][]string `json:"headers"`
	Body    string              `json:"body"`
}

func (v *Verifier) awsProof(ctx context.Context, enc string, reg *registry.Registry) (*registry.Client, Identity, error) {
	id := Identity{Auth: AuthAWS}
	b, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return nil, id, unauthorized("signed request: not base64url")
	}
	var sr SignedRequest
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&sr); err != nil {
		// The decoder's error names the caller's fields: a fixed reason echoes nothing.
		return nil, id, unauthorized("signed request: not a JSON object of url, headers and body")
	}
	req, err := v.stsRequest(ctx, sr)
	if err != nil {
		return nil, id, unauthorized("signed request: " + err.Error())
	}
	id.Issuer = req.URL.Host
	if v.STSLimit != nil && !v.STSLimit.Allow() {
		return nil, id, unauthorized("rate limited: STS calls over the global limit, request not sent")
	}
	arn, err := v.callerARN(req)
	if err != nil {
		return nil, id, unauthorized("STS: " + err.Error())
	}
	id.Subject = arn
	principal, ok := principalARN(arn)
	c, found := workloadFor(reg, func(f registry.Federation) bool { return ok && f.AWS != nil && f.AWS.RoleARN == principal })
	if !found {
		return nil, id, unauthorized(fmt.Sprintf("no workload federates %s", arn))
	}
	return c, id, nil
}

// stsRequest checks the signed request against everything the broker can check without
// the signature, and rebuilds it for sending.
func (v *Verifier) stsRequest(ctx context.Context, sr SignedRequest) (*http.Request, error) {
	u, err := url.Parse(sr.URL)
	if err != nil || u.Scheme != "https" || !stsHost.MatchString(u.Host) || u.Path != "/" || u.RawQuery != "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("url %s is not an STS endpoint", quote(sr.URL))
	}
	if sr.Body != STSBody {
		return nil, errors.New("the body is not GetCallerIdentity")
	}
	h := http.Header{}
	for k, vs := range sr.Headers {
		for _, x := range vs {
			h.Add(k, x)
		}
	}
	if got := h.Values(AudienceHeader); len(got) != 1 || got[0] != v.Audience {
		return nil, fmt.Errorf("%s must be exactly %s", AudienceHeader, v.Audience)
	}
	signed, err := signedHeaders(h.Get("Authorization"))
	if err != nil {
		return nil, err
	}
	for _, need := range []string{"host", strings.ToLower(AudienceHeader)} {
		if !slices.Contains(signed, need) {
			return nil, fmt.Errorf("SignedHeaders lacks %s", need)
		}
	}
	at, err := time.Parse(amzDate, h.Get("X-Amz-Date"))
	if err != nil {
		return nil, errors.New("X-Amz-Date is missing or malformed")
	}
	if skew := v.Now().Sub(at); skew > maxSigningSkew || skew < -maxSigningSkew {
		return nil, fmt.Errorf("signed at %s, more than %s from now", at.Format(time.RFC3339), maxSigningSkew)
	}
	h.Del("Host")
	h.Del("Content-Length")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(sr.Body))
	if err != nil {
		return nil, err
	}
	req.Header = h
	return req, nil
}

func signedHeaders(authorization string) ([]string, error) {
	rest, ok := strings.CutPrefix(authorization, "AWS4-HMAC-SHA256 ")
	if !ok {
		return nil, errors.New("Authorization is not AWS4-HMAC-SHA256")
	}
	for _, part := range strings.Split(rest, ",") {
		if list, ok := strings.CutPrefix(strings.TrimSpace(part), "SignedHeaders="); ok {
			return strings.Split(list, ";"), nil
		}
	}
	return nil, errors.New("Authorization has no SignedHeaders")
}

func (v *Verifier) callerARN(req *http.Request) (string, error) {
	resp, err := v.STS.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Code string `xml:"Error>Code"`
		}
		_ = xml.Unmarshal(b, &e)
		return "", fmt.Errorf("HTTP %d %s", resp.StatusCode, e.Code)
	}
	var out struct {
		Arn string `xml:"GetCallerIdentityResult>Arn"`
	}
	if err := xml.Unmarshal(b, &out); err != nil || out.Arn == "" {
		return "", errors.New("no Arn in the GetCallerIdentity response")
	}
	return out.Arn, nil
}

// principalARN maps the caller STS names to the ARN the registry federates: the role of
// an assumed-role session, or an IAM user as is.
func principalARN(arn string) (string, bool) {
	if m := assumedRole.FindStringSubmatch(arn); m != nil {
		return "arn:aws:iam::" + m[1] + ":role/" + m[2], true
	}
	if iamUser.MatchString(arn) {
		return arn, true
	}
	return "", false
}
