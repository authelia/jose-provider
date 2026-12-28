// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

// Claims has no way to accept options, so the limits a token is parsed with have to reach it.
func TestLimitsStayWithToken(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)

	limits := jose.Limits{MinRSAModulusBits: 1024}
	claims := Claims{Subject: "subject"}
	algs := []jose.SignatureAlgorithm{jose.RS256}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, &jose.SignerOptions{Limits: limits})
	require.NoError(t, err)

	t.Run("Signed", func(t *testing.T) {
		raw, err := Signed(signer).Claims(claims).Serialize()
		require.NoError(t, err)

		token, err := ParseSigned(raw, algs)
		require.NoError(t, err)
		assert.Error(t, token.Claims(&key.PublicKey, new(Claims)))

		token, err = ParseSigned(raw, algs, jose.WithLimits(limits))
		require.NoError(t, err)

		var actual Claims
		require.NoError(t, token.Claims(&key.PublicKey, &actual))
		assert.Equal(t, claims, actual)
	})

	t.Run("SignedAndEncrypted", func(t *testing.T) {
		encrypter, err := jose.NewEncrypter(jose.A128GCM, jose.Recipient{Algorithm: jose.RSA_OAEP, Key: &key.PublicKey},
			(&jose.EncrypterOptions{Limits: limits}).WithContentType("JWT"))
		require.NoError(t, err)

		raw, err := SignedAndEncrypted(signer, encrypter).Claims(claims).Serialize()
		require.NoError(t, err)

		keyAlgs, encs := []jose.KeyAlgorithm{jose.RSA_OAEP}, []jose.ContentEncryption{jose.A128GCM}

		nested, err := ParseSignedAndEncrypted(raw, keyAlgs, encs, algs)
		require.NoError(t, err)
		_, err = nested.Decrypt(key)
		assert.Error(t, err)

		nested, err = ParseSignedAndEncrypted(raw, keyAlgs, encs, algs, jose.WithLimits(limits))
		require.NoError(t, err)
		token, err := nested.Decrypt(key)
		require.NoError(t, err)

		var actual Claims
		require.NoError(t, token.Claims(&key.PublicKey, &actual))
		assert.Equal(t, claims, actual)
	})
}
