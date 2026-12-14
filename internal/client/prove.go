package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/golang-jwt/jwt/v5"

	"github.com/Les-Sherpas/sesame/internal/workload"
)

// DefaultK8sToken is where a pod mounts the projected ServiceAccount token whose
// audience is the broker's public URL.
const DefaultK8sToken = "/var/run/secrets/sesame/token"

// Prover gives the Authorization header that proves a workload's identity to the
// broker's public listener. It is called once per request: tokens rotate and assertions
// are single use.
type Prover interface {
	Authorization(ctx context.Context) (string, error)
}

// proverFromEnv builds the proof SESAME_AUTH names, for the broker whose public URL is
// audience.
func proverFromEnv(mode, audience string, getenv func(string) string) (Prover, error) {
	kind, arg, _ := strings.Cut(mode, ":")
	switch kind {
	case "k8s":
		if arg == "" {
			arg = DefaultK8sToken
		}
		return K8sToken{Path: arg}, nil
	case "github-actions":
		u, tok := getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
		if arg != "" || u == "" || tok == "" {
			return nil, errors.New("SESAME_AUTH=github-actions needs ACTIONS_ID_TOKEN_REQUEST_URL and ACTIONS_ID_TOKEN_REQUEST_TOKEN: give the job `permissions: id-token: write`")
		}
		return &GitHubActions{RequestURL: u, RequestToken: tok, Audience: audience, HTTP: &http.Client{Timeout: 30 * time.Second}}, nil
	case "aws":
		if arg != "" {
			return nil, errors.New("SESAME_AUTH=aws takes no argument: the region comes from AWS_REGION")
		}
		return &AWS{Audience: audience, Region: getenv("AWS_REGION"), Now: time.Now}, nil
	case "key":
		name, file, ok := strings.Cut(arg, ":")
		if !ok || name == "" || file == "" {
			return nil, errors.New("SESAME_AUTH=key:<client>:<private key file>")
		}
		return &Assertion{Client: name, KeyFile: file, Audience: audience, Now: time.Now}, nil
	}
	return nil, fmt.Errorf("SESAME_AUTH=%q: want k8s[:<token file>], github-actions, aws or key:<client>:<file>", mode)
}

// K8sToken presents the projected ServiceAccount token at Path, reread on every call
// because kubelet rotates it.
type K8sToken struct{ Path string }

func (k K8sToken) Authorization(context.Context) (string, error) {
	b, err := os.ReadFile(k.Path)
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" {
		return "", fmt.Errorf("%s is empty", k.Path)
	}
	return "Bearer " + tok, nil
}

// GitHubActions asks the job's OIDC endpoint for a token whose audience is the broker.
type GitHubActions struct {
	RequestURL, RequestToken, Audience string
	HTTP                               *http.Client
}

func (g *GitHubActions) Authorization(ctx context.Context) (string, error) {
	u, err := url.Parse(g.RequestURL)
	if err != nil {
		return "", fmt.Errorf("ACTIONS_ID_TOKEN_REQUEST_URL: %w", err)
	}
	q := u.Query()
	q.Set("audience", g.Audience)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "bearer "+g.RequestToken)
	resp, err := g.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("GitHub OIDC token: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub OIDC token: HTTP %d", resp.StatusCode)
	}
	var out struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil || out.Value == "" {
		return "", errors.New("GitHub OIDC token: no value in the response")
	}
	return "Bearer " + out.Value, nil
}

// AWS signs a GetCallerIdentity request bound to the broker, with the SDK's default
// credentials unless Credentials is set. The broker sends it to STS.
type AWS struct {
	Audience, Region string
	Credentials      aws.CredentialsProvider
	Now              func() time.Time

	mu sync.Mutex // guards Credentials, set from the default config on first use
}

// provider loads the SDK's default credentials once: its provider caches them until
// they near expiry, so later requests neither reread the config nor ask IMDS again.
func (a *AWS) provider(ctx context.Context) (aws.CredentialsProvider, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.Credentials == nil {
		cfg, err := config.LoadDefaultConfig(ctx)
		if err != nil {
			return nil, err
		}
		a.Credentials = cfg.Credentials
	}
	return a.Credentials, nil
}

func (a *AWS) Authorization(ctx context.Context) (string, error) {
	provider, err := a.provider(ctx)
	if err != nil {
		return "", fmt.Errorf("AWS credentials: %w", err)
	}
	creds, err := provider.Retrieve(ctx)
	if err != nil {
		return "", fmt.Errorf("AWS credentials: %w", err)
	}
	host, region := "sts.amazonaws.com", "us-east-1"
	if a.Region != "" {
		host, region = "sts."+a.Region+".amazonaws.com", a.Region
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+host+"/", strings.NewReader(workload.STSBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	req.Header.Set(workload.AudienceHeader, a.Audience)
	sum := sha256.Sum256([]byte(workload.STSBody))
	if err := v4.NewSigner().SignHTTP(ctx, creds, req, hex.EncodeToString(sum[:]), "sts", region, a.Now()); err != nil {
		return "", err
	}
	b, err := json.Marshal(workload.SignedRequest{URL: req.URL.String(), Headers: req.Header, Body: workload.STSBody})
	if err != nil {
		return "", err
	}
	return workload.AWSScheme + " " + base64.RawURLEncoding.EncodeToString(b), nil
}

// Assertion signs a one-minute, single-use JWT with the workload's Ed25519 key.
type Assertion struct {
	Client, KeyFile, Audience string
	Now                       func() time.Time
}

func (a *Assertion) Authorization(context.Context) (string, error) {
	key, err := ReadKey(a.KeyFile)
	if err != nil {
		return "", err
	}
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	now := a.Now()
	s, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.RegisteredClaims{
		Issuer: a.Client, Subject: a.Client, Audience: jwt.ClaimStrings{a.Audience},
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)), ID: hex.EncodeToString(jti),
	}).SignedString(key)
	if err != nil {
		return "", err
	}
	return "Bearer " + s, nil
}

// GenerateKey writes a new Ed25519 private key to path (PKCS#8 PEM, mode 0600, never over
// an existing file) and returns its public key as the registry's public_key value.
func GenerateKey(path string) (string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return "ed25519:" + base64.RawURLEncoding.EncodeToString(pub), nil
}

func ReadKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s is not a PKCS#8 PEM private key", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	ed, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s holds a %T, not an Ed25519 key", path, k)
	}
	return ed, nil
}
