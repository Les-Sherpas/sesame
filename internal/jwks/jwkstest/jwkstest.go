// Package jwkstest renders public keys as a JWKS document, for tests.
package jwkstest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"math/big"
	"slices"
)

// JSON renders keys (kid -> *rsa.PublicKey or P-256 *ecdsa.PublicKey) as {"keys":[...]},
// in kid order.
func JSON(keys map[string]crypto.PublicKey) string {
	b64 := base64.RawURLEncoding.EncodeToString
	out := []map[string]string{}
	for _, kid := range slices.Sorted(maps.Keys(keys)) {
		switch k := keys[kid].(type) {
		case *rsa.PublicKey:
			out = append(out, map[string]string{"kty": "RSA", "kid": kid, "use": "sig", "n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes())})
		case *ecdsa.PublicKey:
			b, err := k.Bytes()
			if err != nil {
				panic(err)
			}
			out = append(out, map[string]string{"kty": "EC", "kid": kid, "use": "sig", "crv": "P-256", "x": b64(b[1:33]), "y": b64(b[33:])})
		default:
			panic(fmt.Sprintf("jwkstest: unsupported key %T", k))
		}
	}
	b, err := json.Marshal(map[string]any{"keys": out})
	if err != nil {
		panic(err)
	}
	return string(b)
}
