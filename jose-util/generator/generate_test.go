// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package generator

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

func TestNewEncryptionKeyECDHES(t *testing.T) {
	for _, alg := range []jose.KeyAlgorithm{jose.ECDH_ES, jose.ECDH_ES_A128KW, jose.ECDH_ES_A192KW, jose.ECDH_ES_A256KW} {
		t.Run(string(alg), func(t *testing.T) {
			public, private, err := NewEncryptionKey(alg, 255)
			require.NoError(t, err)

			key, ok := private.(*ecdh.PrivateKey)
			require.True(t, ok, "%T", private)
			assert.Equal(t, key.PublicKey(), public)

			jwk := jose.JSONWebKey{Key: private, Algorithm: string(alg), Use: "enc"}
			assert.True(t, jwk.Valid())

			for _, bits := range []int{0, 256, 384, 521} {
				public, _, err = NewEncryptionKey(alg, bits)
				require.NoError(t, err)
				assert.IsType(t, &ecdsa.PublicKey{}, public)
			}

			_, _, err = NewEncryptionKey(alg, 448)
			assert.Error(t, err)
		})
	}
}

func TestLoadX25519Keys(t *testing.T) {
	public, private, err := NewEncryptionKey(jose.ECDH_ES, 255)
	require.NoError(t, err)

	der, err := x509.MarshalPKIXPublicKey(public)
	require.NoError(t, err)
	loaded, err := LoadPublicKey(der)
	require.NoError(t, err)
	assert.Equal(t, public, loaded)

	der, err = x509.MarshalPKCS8PrivateKey(private)
	require.NoError(t, err)
	loaded, err = LoadPrivateKey(der)
	require.NoError(t, err)
	assert.Equal(t, private, loaded)
}

func TestNewKeyRSABounds(t *testing.T) {
	for _, bits := range []int{2047, jose.DefaultMaxRSAModulusBits + 1} {
		_, _, err := NewSigningKey(jose.RS256, bits)
		assert.ErrorContains(t, err, "invalid key size")

		_, _, err = NewEncryptionKey(jose.RSA_OAEP, bits)
		assert.ErrorContains(t, err, "invalid key size")
	}
}
