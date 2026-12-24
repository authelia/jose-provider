// SPDX-FileCopyrightText: 2026 The Go JOSE Authors.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

//go:build go1.27

package generator

import (
	"crypto/mldsa"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestNewMLDSASigningKey(t *testing.T) {
	for _, alg := range []jose.SignatureAlgorithm{jose.ML_DSA_44, jose.ML_DSA_65, jose.ML_DSA_87} {
		t.Run(string(alg), func(t *testing.T) {
			pub, priv, err := NewSigningKey(alg, 0)
			require.NoError(t, err, "NewSigningKey")
			_, ok := pub.(*mldsa.PublicKey)
			assert.True(t, ok, "public key is %T; want *mldsa.PublicKey", pub)
			privKey, ok := priv.(*mldsa.PrivateKey)
			require.True(t, ok, "private key is %T; want *mldsa.PrivateKey", priv)

			// jose-util generate relies on all three of these.
			jwk := jose.JSONWebKey{Key: privKey, Algorithm: string(alg), Use: "sig"}
			assert.True(t, jwk.Valid(), "generated private JWK is not valid")
			assert.False(t, jwk.IsPublic(), "generated private JWK reported as public")
			pubJWK := jwk.Public()
			assert.True(t, pubJWK.IsPublic(), "Public() did not yield a public JWK")
		})
	}
}

func TestNewMLDSASigningKeyRejectsKeySize(t *testing.T) {
	for _, alg := range []jose.SignatureAlgorithm{jose.ML_DSA_44, jose.ML_DSA_65, jose.ML_DSA_87} {
		t.Run(string(alg), func(t *testing.T) {
			_, _, err := NewSigningKey(alg, 4096)
			assert.Error(t, err, "NewSigningKey accepted a key size for an ML-DSA algorithm")
		})
	}
}

func TestNewSigningKeyStillRejectsUnknown(t *testing.T) {
	_, _, err := NewSigningKey(jose.SignatureAlgorithm("bogus"), 0)
	assert.Error(t, err, "NewSigningKey accepted an unknown algorithm")
}
