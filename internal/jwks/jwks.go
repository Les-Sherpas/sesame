// Package jwks parses JSON Web Key Sets (RFC 7517) into the public keys that verify
// RS256 and ES256 tokens. A key of another type, another use, or too weak is skipped:
// a provider's set may carry keys for other purposes.
package jwks

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

// Set maps a key ID to its keys, each an *rsa.PublicKey (2048 to 8192 bits) or a P-256
// *ecdsa.PublicKey. RFC 7517 lets two keys share a kid, and kid-less keys all fall
// under "": a token naming a kid is checked against every key under it.
type Set map[string][]crypto.PublicKey

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func Parse(b []byte) (Set, error) {
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	out := Set{}
	for _, k := range doc.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		pub := k.public()
		if pub == nil {
			continue
		}
		out[k.Kid] = append(out[k.Kid], pub)
	}
	if len(out) == 0 {
		return nil, errors.New("jwks: no RSA signing key of 2048 to 8192 bits and no P-256 signing key")
	}
	return out, nil
}

// public returns the key, or nil for a key this package does not use.
func (k jwk) public() crypto.PublicKey {
	dec := base64.RawURLEncoding.DecodeString
	switch k.Kty {
	case "RSA":
		n, err1 := dec(k.N)
		e, err2 := dec(k.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
			return nil
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		// The upper bound keeps a hostile key set from making each verification costly.
		if pub.N.BitLen() < 2048 || pub.N.BitLen() > 8192 || pub.E < 3 || pub.E%2 == 0 || pub.E > 1<<31-1 {
			return nil
		}
		return pub
	case "EC":
		if k.Crv != "P-256" {
			return nil
		}
		x, err1 := dec(k.X)
		y, err2 := dec(k.Y)
		if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
			return nil
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return nil
		}
		return pub
	}
	return nil
}
