package jwks

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"

	"github.com/Les-Sherpas/sesame/internal/jwks/jwkstest"
)

func TestParseKeepsUsableKeys(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	set, err := Parse([]byte(jwkstest.JSON(map[string]crypto.PublicKey{"r": &rk.PublicKey, "e": &ek.PublicKey})))
	if err != nil {
		t.Fatal(err)
	}
	if !rk.PublicKey.Equal(set["r"]) || !ek.PublicKey.Equal(set["e"]) {
		t.Fatalf("set = %v", set)
	}
}

func TestParseSkipsOrRefuses(t *testing.T) {
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	good := strings.TrimSuffix(strings.TrimPrefix(jwkstest.JSON(map[string]crypto.PublicKey{"r": &rk.PublicKey}), `{"keys":[`), `]}`)
	weakJWK := strings.TrimSuffix(strings.TrimPrefix(jwkstest.JSON(map[string]crypto.PublicKey{"w": &weak.PublicKey}), `{"keys":[`), `]}`)
	cases := map[string]string{
		"not JSON":            `{`,
		"empty":               `{"keys":[]}`,
		"only a 1024-bit key": `{"keys":[` + weakJWK + `]}`,
		"RSA exponent 1":      `{"keys":[` + strings.Replace(good, `"e":"AQAB"`, `"e":"AQ"`, 1) + `]}`,
		"only an enc key":     `{"keys":[` + strings.Replace(good, `"use":"sig"`, `"use":"enc"`, 1) + `]}`,
		"only an OKP key":     `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"o","x":"AAAA"}]}`,
		"only a P-384 key":    `{"keys":[{"kty":"EC","crv":"P-384","kid":"p","x":"AAAA","y":"AAAA"}]}`,
		"point off the curve": `{"keys":[{"kty":"EC","crv":"P-256","kid":"p","x":"` + strings.Repeat("A", 43) + `","y":"` + strings.Repeat("B", 43) + `"}]}`,
		"duplicate kid":       `{"keys":[` + good + `,` + good + `]}`,
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			if set, err := Parse([]byte(doc)); err == nil {
				t.Fatalf("Parse accepted %s: %v", name, set)
			}
		})
	}
}
