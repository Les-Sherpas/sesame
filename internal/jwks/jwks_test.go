package jwks

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"math/big"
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
	if len(set["r"]) != 1 || !rk.PublicKey.Equal(set["r"][0]) || len(set["e"]) != 1 || !ek.PublicKey.Equal(set["e"][0]) {
		t.Fatalf("set = %v", set)
	}
}

// Two keys under one kid, as a provider rotating kid-less keys serves, are both kept.
func TestParseKeepsKeysSharingAKid(t *testing.T) {
	a, _ := rsa.GenerateKey(rand.Reader, 2048)
	b, _ := rsa.GenerateKey(rand.Reader, 2048)
	one := func(k *rsa.PrivateKey) string {
		return strings.TrimSuffix(strings.TrimPrefix(jwkstest.JSON(map[string]crypto.PublicKey{"": &k.PublicKey}), `{"keys":[`), `]}`)
	}
	set, err := Parse([]byte(`{"keys":[` + one(a) + `,` + one(b) + `]}`))
	if err != nil || len(set[""]) != 2 || !a.PublicKey.Equal(set[""][0]) || !b.PublicKey.Equal(set[""][1]) {
		t.Fatalf("set = %v, err = %v", set, err)
	}
}

func TestParseSkipsOrRefuses(t *testing.T) {
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	good := strings.TrimSuffix(strings.TrimPrefix(jwkstest.JSON(map[string]crypto.PublicKey{"r": &rk.PublicKey}), `{"keys":[`), `]}`)
	weakJWK := strings.TrimSuffix(strings.TrimPrefix(jwkstest.JSON(map[string]crypto.PublicKey{"w": &weak.PublicKey}), `{"keys":[`), `]}`)
	// A modulus is not checked for primes: an 8200-bit number with an odd exponent will do.
	big8200 := new(big.Int).Lsh(big.NewInt(1), 8199)
	huge := strings.TrimSuffix(strings.TrimPrefix(jwkstest.JSON(map[string]crypto.PublicKey{"h": &rsa.PublicKey{N: big8200, E: 65537}}), `{"keys":[`), `]}`)
	cases := map[string]string{
		"not JSON":             `{`,
		"empty":                `{"keys":[]}`,
		"only a 1024-bit key":  `{"keys":[` + weakJWK + `]}`,
		"RSA exponent 1":       `{"keys":[` + strings.Replace(good, `"e":"AQAB"`, `"e":"AQ"`, 1) + `]}`,
		"only an enc key":      `{"keys":[` + strings.Replace(good, `"use":"sig"`, `"use":"enc"`, 1) + `]}`,
		"only an OKP key":      `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"o","x":"AAAA"}]}`,
		"only a P-384 key":     `{"keys":[{"kty":"EC","crv":"P-384","kid":"p","x":"AAAA","y":"AAAA"}]}`,
		"point off the curve":  `{"keys":[{"kty":"EC","crv":"P-256","kid":"p","x":"` + strings.Repeat("A", 43) + `","y":"` + strings.Repeat("B", 43) + `"}]}`,
		"only an 8200-bit key": `{"keys":[` + huge + `]}`,
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			if set, err := Parse([]byte(doc)); err == nil {
				t.Fatalf("Parse accepted %s: %v", name, set)
			}
		})
	}
}
