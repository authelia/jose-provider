// SPDX-FileCopyrightText: 2016 Zbigniew Mandziejewicz
// SPDX-FileCopyrightText: 2016 Square, Inc.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
)

var (
	hmacSignedToken                string
	rsaSignedToken                 = `eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJpc3N1ZXIiLCJzY29wZXMiOlsiczEiLCJzMiJdLCJzdWIiOiJzdWJqZWN0In0.UDDtyK9gC9kyHltcP7E_XODsnqcJWZIiXeGmSAH7SE9YKy3N0KSfFIN85dCNjTfs6zvy4rkrCHzLB7uKAtzMearh3q7jL4nxbhUMhlUcs_9QDVoN4q_j58XmRqBqRnBk-RmDu9TgcV8RbErP4awpIhwWb5UU-hR__4_iNbHdKqwSUPDKYGlf5eicuiYrPxH8mxivk4LRD-vyRdBZZKBt0XIDnEU4TdcNCzAXojkftqcFWYsczwS8R4JHd1qYsMyiaWl4trdHZkO4QkeLe34z4ZAaPMt3wE-gcU-VoqYTGxz-K3Le2VaZ0r3j_z6bOInsv0yngC_cD1dCXMyQJWnWjQ`
	rsaSignedTokenWithKid          = `eyJhbGciOiJSUzI1NiIsImtpZCI6ImZvb2JhciJ9.eyJpc3MiOiJpc3N1ZXIiLCJzY29wZXMiOlsiczEiLCJzMiJdLCJzdWIiOiJzdWJqZWN0In0.RxZhTRfPDb6UJ58FwvC89GgJGC8lAO04tz5iLlBpIJsyPZB0X_UgXSj0SGVFm2jbP_i-ZVH4HFC2fMB1n-so9CnCOpunWwhYNdgF6ewQJ0ADTWwfDGsK12UOmyT2naaZN8ZUBF8cgPtOgdWqQjk2Ng9QFRJxlUuKYczBp7vjWvgX8WMwQcaA-eK7HtguR4e9c4FMbeFK8Soc4jCsVTjIKdSn9SErc42gFu65NI1hZ3OPe_T7AZqdDjCkJpoiJ65GdD_qvGkVndJSEcMp3riXQpAy0JbctVkYecdFaGidbxHRrdcQYHtKn-XGMCh2uoBKleUr1fTMiyCGPQQesy3xHw`
	invalidPayloadSignedToken      = `eyJhbGciOiJIUzI1NiJ9.aW52YWxpZC1wYXlsb2Fk.ScBKKm18jcaMLGYDNRUqB5gVMRZl4DM6dh3ShcxeNgY`
	invalidPartsSignedToken        = `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzdWJqZWN0IiwiaXNzIjoiaXNzdWVyIiwic2NvcGVzIjpbInMxIiwiczIiXX0`
	hmacEncryptedToken             = `eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4R0NNIn0..NZrU98U4QNO0y-u6.HSq5CvlmkUT1BPqLGZ4.1-zuiZ4RbHrTTUoA8Dvfhg`
	rsaEncryptedToken              = `eyJhbGciOiJSU0ExXzUiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0.IvkVHHiI8JwwavvTR80xGjYvkzubMrZ-TDDx8k8SNJMEylfFfNUc7F2rC3WAABF_xmJ3SW2A6on-S6EAG97k0RsjqHHNqZuaFpDvjeuLqZFfYKzI45aCtkGG4C2ij2GbeySqJ784CcvFJPUWJ-6VPN2Ho2nhefUSqig0jE2IvOKy1ywTj_VBVBxF_dyXFnXwxPKGUQr3apxrWeRJfDh2Cf8YPBlLiRznjfBfwgePB1jP7WCZNwItj10L7hsT_YWEx01XJcbxHaXFLwKyVzwWaDhreFyaWMRbGqEfqVuOT34zfmhLDhQlgLLwkXrvYqX90NsQ9Ftg0LLIfRMbsfdgug.BFy2Tj1RZN8yq2Lk-kMiZQ.9Z0eOyPiv5cEzmXh64RlAQ36Uvz0WpZgqRcc2_69zHTmUOv0Vnl1I6ks8sTraUEvukAilolNBjBj47s0b4b-Og.VM8-eJg5ZsqnTqs0LtGX_Q`
	invalidPayloadEncryptedToken   = `eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4R0NNIn0..T4jCS4Yyw1GCH0aW.y4gFaMITdBs_QZM8RKrL.6MPyk1cMVaOJFoNGlEuaRQ`
	invalidPartsEncryptedToken     = `eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4R0NNIn0..NZrU98U4QNO0y-u6.HSq5CvlmkUT1BPqLGZ4`
	signedAndEncryptedToken        = `eyJhbGciOiJSU0ExXzUiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2IiwiY3R5IjoiSldUIn0.icnR7M1HSgMDaUnJhfzT5nLmT0eRPeNsKPkioNcyq9TZsm-LgbE7wZkNFGfQqYwvbmrZ3UpOhNkrq4n2KN3N1dtjH9TVxzfMxz2OMh0dRWUNMi58EMadhmIpH3PLyyaeDyd0dyHpOIRPFTAoOdn2GoO_flV5CvPMhgdVKYB3h3vQW-ZZDu4cOZwXAjTuThdoUZCNWFhJhXyj-PrKLyVpX6rE1o4X05IS8008SLZyx-PZlsUPyLs6CJi7Z4PzZRzOJTV00a-7UOi-fBKBZV5V8eRpWuzJ673pMALlRCBzrRin-JeEA_QnAejtMAHG7RSGP60easQN4I-0jLTQNNNynw.oFrO-5ZgRrnWmbkPsbyMiQ.BVaWUzlrdfhe0otPJpb3DGoDCT6-BOmN_Pgq5NOqVFYIAwG5pM4pf7TaiPUJeQLf0phbLgpT4RfJ20Zhwfc2MH5unCqc8TZEP2dOrYRhb8o-X57x6IQppIDbjK2i_CAWf3yF5JUB7qRqOizpKZTh3HFTVEglY3WF8tAJ8KpnatTUmwcnqlyjdBFvYu4usiyvc_u9wNbXx5-lFt0slQYleHQMUirBprKyswIBjMoFJEe7kDvU_MCKI4NI9_fSfWJpaUdNxQEvRYR1PV4ZQdwBY0X9u2n2QH5iVQMrmgmQ5hPbWxwRv1-7jXBMPBpGeFQZHeEtSwif1_Umwyt8cDyRChb3OM7XQ3eY0UJRrbmvhcLWIcMp8FpblDaBinbjD6qIVXZVmaAdIbi2a_HblfoeL3-UABb82AAxOqQcAFjDEDTR2TFalDXSwgPZrAaQ_Mql3eFe9r2y0UVkgG7XYF4ik8sSK48CkZPUvkZFr-K9QMq-RZLzT3Zw0edxNaKgje27S26H9qClh6CCr9nk38AZZ76_Xz7f-Fil5xI0Dq95UzvwW__U3JJWE6OVUVx_RVJgdOJn8_B7hluckwBLUblscA.83pPXNnH0sKgHvFboiJVDA`
	invalidSignedAndEncryptedToken = `eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2IiwidHlwIjoiSldUIn0K..PmqSKNuL84466r0zAFCy6A.sSN_7NJs4l7FAj6HcBzdYjV3FGu1MsqZCk_zNjpp6qsYynR3pJWU3jLUVYrRkeQKOaJAmDwOHHdrq9tBPh4-GD3zgtM1Fm5mJ2oVrbQUr2nllYWIsdb2LhVR9pxdhjDm6wlpJxcIuY1PkeMIVUupXEBEemk9atiJWAjoGqXVPO_pI6-egGseqYo1PjUXY7Cnz6SBq0W3yNk3Edf_xA-lLZuiALuatsweNJUbTwqTzhOHQ6aPAiPafc7jQGvp9YXYi6X5oQ85cXPTCnGQWS7LMHPME5gRzb4_Cz7M1QhZGdbOS8bLnxKMRZwbhvdc9-JhTqi8JbA0mp0OnWr77iPBCeFAUVEbqxTMeWOwLCQ6RjoTtx3vXnVfgqKSrkdMKGhC33tEfxy_Wg5WEm_3jeITSCvQJtwItNVhhlOrcqPD71JMLhneAnRtSqys5TbporUOpwi43DStCYBdrueE-M0dlo3C6tO0KDgAgg48JaiW_76AcO32vJTKKl9rZ0ybku58lqHJtMNR4bJ7PjTv3hPhfA.p4VEoJ3y7THiJwRpXBlsHQ`
)

type customClaims struct {
	Scopes []string `json:"scopes,omitempty"`
}

func init() {
	var err error

	hmacSignedToken, err = Signed(hmacSigner).Claims(Claims{
		Subject: "subject",
		Issuer:  "issuer",
	}).Claims(customClaims{
		Scopes: []string{"s1", "s2"},
	}).Serialize()
	if err != nil {
		panic(err)
	}
}

func TestGetClaimsWithoutVerification(t *testing.T) {
	tok, err := ParseSigned(hmacSignedToken, []jose.SignatureAlgorithm{jose.HS256})
	if assert.NoError(t, err, "Error parsing signed token.") {
		c := &Claims{}
		c2 := &customClaims{}

		err := tok.UnsafeClaimsWithoutVerification(c, c2)
		assert.NoError(t, err, "Error not expected")
		assert.Equal(t, "subject", c.Subject)
		assert.Equal(t, "issuer", c.Issuer)
		assert.Equal(t, []string{"s1", "s2"}, c2.Scopes)
	}

	tok, err = ParseEncrypted(hmacEncryptedToken, []jose.KeyAlgorithm{jose.DIRECT}, []jose.ContentEncryption{jose.A128GCM})
	if assert.NoError(t, err, "Error parsing encrypted token.") {
		c := Claims{}
		err := tok.UnsafeClaimsWithoutVerification(c)
		assert.Error(t, err, "Error expected")
	}
}

func TestDecodeTokenWithJWKS(t *testing.T) {
	jwks := &jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{
			{
				KeyID: "foobar",
				Key:   &testPrivRSAKey1.PublicKey,
			},
		},
	}

	tok, err := ParseSigned(rsaSignedTokenWithKid, []jose.SignatureAlgorithm{jose.RS256})
	if assert.NoError(t, err, "Error parsing signed token.") {
		cl := make(map[string]any)
		expected := map[string]any{
			"sub":    "subject",
			"iss":    "issuer",
			"scopes": []any{"s1", "s2"},
		}

		if assert.NoError(t, tok.Claims(jwks, &cl)) {
			assert.Equal(t, expected, cl)
		}

		cl = make(map[string]any)
		if assert.NoError(t, tok.Claims(*jwks, &cl)) {
			assert.Equal(t, expected, cl)
		}
	}
}

func TestDecodeSymmetricTokenWithJWKS(t *testing.T) {
	key := jose.JSONWebKey{Key: sharedKey, KeyID: "hk", Algorithm: string(jose.HS256)}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: key}, nil)
	require.NoError(t, err)

	raw, err := Signed(signer).Claims(Claims{Subject: "subject"}).Serialize()
	require.NoError(t, err)

	tok, err := ParseSigned(raw, []jose.SignatureAlgorithm{jose.HS256})
	require.NoError(t, err)
	require.Len(t, tok.Headers, 1)
	assert.Equal(t, "hk", tok.Headers[0].KeyID)

	var claims Claims

	require.NoError(t, tok.Claims(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key}}, &claims))
	assert.Equal(t, "subject", claims.Subject)
}

// TestDecodeTokenWithMismatchedJWKSKID tests a case where the JWT has a KID
// header which does not match any of the keys in the JWKS.
func TestDecodeTokenWithMismatchedJWKSKID(t *testing.T) {
	jwks := &jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{
			{
				KeyID: "does-not-match",
				Key:   &testPrivRSAKey1.PublicKey,
			},
		},
	}

	tok, err := ParseSigned(rsaSignedTokenWithKid, []jose.SignatureAlgorithm{jose.RS256})
	if assert.NoError(t, err, "Error parsing signed token.") {
		cl := make(map[string]any)
		err := tok.Claims(jwks, &cl)
		assert.Error(t, err, "Expected error when JWT KID does not match any key in JWKS.")
		assert.ErrorIs(t, err, jose.ErrJWKSKidNotFound)
	}

	tok, err = ParseSigned(rsaSignedToken, []jose.SignatureAlgorithm{jose.RS256})
	if assert.NoError(t, err, "Error parsing signed token.") {
		cl := make(map[string]any)
		err := tok.Claims(jwks, &cl)
		assert.Error(t, err, "Expected error when JWT KID does not match any key in JWKS.")
		assert.ErrorIs(t, err, jose.ErrJWKSKidNotFound)
	}
}

func TestDecodeToken(t *testing.T) {
	tok, err := ParseSigned(hmacSignedToken, []jose.SignatureAlgorithm{jose.HS256})
	if assert.NoError(t, err, "Error parsing signed token.") {
		c := &Claims{}

		c2 := &customClaims{}
		if assert.NoError(t, tok.Claims(sharedKey, c, c2)) {
			assert.Equal(t, "subject", c.Subject)
			assert.Equal(t, "issuer", c.Issuer)
			assert.Equal(t, []string{"s1", "s2"}, c2.Scopes)
		}
	}

	assert.Equal(t, "go-jose/go-jose: error in cryptographic primitive", tok.Claims([]byte("invalid-secret")).Error())

	tok2, err := ParseSigned(rsaSignedToken, []jose.SignatureAlgorithm{jose.RS256})
	if assert.NoError(t, err, "Error parsing encrypted token.") {
		c := make(map[string]any)
		if assert.NoError(t, tok2.Claims(&testPrivRSAKey1.PublicKey, &c)) {
			assert.Equal(t, map[string]any{
				"sub":    "subject",
				"iss":    "issuer",
				"scopes": []any{"s1", "s2"},
			}, c)
		}
	}

	assert.Equal(t, "go-jose/go-jose: error in cryptographic primitive", tok.Claims(&testPrivRSAKey2.PublicKey).Error())

	tok3, err := ParseSigned(invalidPayloadSignedToken, []jose.SignatureAlgorithm{jose.HS256})
	if assert.NoError(t, err, "Error parsing signed token.") {
		assert.Error(t, tok3.Claims(sharedKey, &Claims{}), "Expected unmarshaling claims to fail.")
	}

	_, err = ParseSigned(invalidPartsSignedToken, []jose.SignatureAlgorithm{jose.HS256})
	assert.Equal(t, "go-jose/go-jose: compact JWS format must have three parts", err.Error())

	tok4, err := ParseEncrypted(hmacEncryptedToken, []jose.KeyAlgorithm{jose.DIRECT}, []jose.ContentEncryption{jose.A128GCM})
	if assert.NoError(t, err, "Error parsing encrypted token.") {
		c := Claims{}
		if assert.NoError(t, tok4.Claims(sharedEncryptionKey, &c)) {
			assert.Equal(t, "foo", c.Subject)
		}
	}

	assert.Equal(t, "go-jose/go-jose: error in cryptographic primitive", tok4.Claims([]byte("invalid-secret-key")).Error())

	_, err = ParseEncrypted(rsaEncryptedToken, []jose.KeyAlgorithm{jose.RSA1_5}, []jose.ContentEncryption{jose.A128CBC_HS256})
	assert.Error(t, err, "Expected error trying to parse token with symmetric encryption algorithm")

	tok6, err := ParseEncrypted(invalidPayloadEncryptedToken, []jose.KeyAlgorithm{jose.DIRECT}, []jose.ContentEncryption{jose.A128GCM})
	if assert.NoError(t, err, "Error parsing encrypted token.") {
		assert.Error(t, tok6.Claims(sharedEncryptionKey, &Claims{}))
	}

	_, err = ParseEncrypted(invalidPartsEncryptedToken, []jose.KeyAlgorithm{jose.DIRECT}, []jose.ContentEncryption{jose.A128GCM})
	assert.Equal(t, "go-jose/go-jose: compact JWE format must have five parts", err.Error())

	tok7, err := ParseSignedAndEncrypted(signedAndEncryptedToken,
		[]jose.KeyAlgorithm{jose.RSA1_5},
		[]jose.ContentEncryption{jose.A128CBC_HS256},
		[]jose.SignatureAlgorithm{jose.RS256},
	)
	if assert.NoError(t, err, "Error parsing signed and encrypted token.") {
		inner, err := tok7.Decrypt(testPrivRSAKey1)
		if assert.NoError(t, err, "Error decrypting signed and encrypted token.") {
			c := &Claims{}
			if assert.NoError(t, inner.Claims(&testPrivRSAKey1.PublicKey, c)) {
				assert.Equal(t, "subject", c.Subject)
				assert.Equal(t, "issuer", c.Issuer)
			}
		}
	}

	_, err = ParseSignedAndEncrypted(invalidSignedAndEncryptedToken,
		[]jose.KeyAlgorithm{jose.DIRECT},
		[]jose.ContentEncryption{jose.A128CBC_HS256},
		[]jose.SignatureAlgorithm{jose.RS256})
	assert.Equal(t, "go-jose/go-jose/jwt: expected content type to be JWT (cty header)", err.Error())
}

func TestTamperedJWT(t *testing.T) {
	key := []byte("1234567890123456")

	sig, _ := jose.NewEncrypter(
		jose.A128GCM,
		jose.Recipient{Algorithm: jose.DIRECT, Key: key},
		(&jose.EncrypterOptions{}).WithType("JWT"))

	cl := Claims{
		Subject: "foo",
		Issuer:  "bar",
	}

	raw, _ := Encrypted(sig).Claims(cl).Serialize()

	// Modify with valid base64 junk.
	r := strings.Split(raw, ".")
	r[2] = "b3RoZXJ0aGluZw"
	raw = strings.Join(r, ".")

	tok, _ := ParseEncrypted(raw, []jose.KeyAlgorithm{jose.DIRECT}, []jose.ContentEncryption{jose.A128GCM})

	cl = Claims{}
	err := tok.Claims(key, &cl)
	assert.Error(t, err, "Claims() on invalid token should fail")
}

// RFC 7519 Section 7.2 step 10.
func TestClaimsRejectsAPayloadWhichIsNotAnObject(t *testing.T) {
	key := []byte("0123456789ABCDEF0123456789ABCDEF")

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: key}, nil)
	require.NoError(t, err)

	parse := func(t *testing.T, payload string) *JSONWebToken {
		t.Helper()

		obj, err := signer.Sign([]byte(payload))
		require.NoError(t, err)

		serialized, err := obj.CompactSerialize()
		require.NoError(t, err)

		tok, err := ParseSigned(serialized, []jose.SignatureAlgorithm{jose.HS256})
		require.NoError(t, err)

		return tok
	}

	for _, payload := range []string{"null", " null ", "[]", `"sub"`, "1", "true"} {
		t.Run(payload, func(t *testing.T) {
			tok := parse(t, payload)

			var claims Claims

			var dest any

			err := tok.Claims(key, &claims)
			assert.ErrorIs(t, err, ErrInvalidClaims, "Claims(&Claims{}): got %v, want %v", err, ErrInvalidClaims)

			err = tok.Claims(key, &dest)
			assert.ErrorIs(t, err, ErrInvalidClaims, "Claims(&any): got %v, want %v", err, ErrInvalidClaims)

			err = tok.UnsafeClaimsWithoutVerification(&claims)
			assert.ErrorIs(t, err, ErrInvalidClaims, "UnsafeClaimsWithoutVerification: got %v, want %v", err, ErrInvalidClaims)
		})
	}

	var claims Claims

	if err := parse(t, ` {"iss":"issuer"} `).Claims(key, &claims); err != nil || claims.Issuer != "issuer" {
		assert.Failf(t, "unexpected result", "Claims: got %v and issuer %q for a claims set surrounded by whitespace", err, claims.Issuer)
	}
}

// RFC 7519 Section 5.2 and Appendix A.2.
func TestParseSignedAndEncryptedAcceptsAsymmetricKeyAlgorithms(t *testing.T) {
	sigKey := []byte("0123456789ABCDEF0123456789ABCDEF")

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: sigKey}, nil)
	require.NoError(t, err)

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	testCases := []struct {
		alg    jose.KeyAlgorithm
		encKey any
		decKey any
		pbes2  bool
	}{
		{alg: jose.RSA_OAEP, encKey: &testPrivRSAKey1.PublicKey, decKey: testPrivRSAKey1},
		{alg: jose.RSA_OAEP_256, encKey: &testPrivRSAKey1.PublicKey, decKey: testPrivRSAKey1},
		{alg: jose.RSA_OAEP_384, encKey: &testPrivRSAKey1.PublicKey, decKey: testPrivRSAKey1},
		{alg: jose.RSA_OAEP_512, encKey: &testPrivRSAKey1.PublicKey, decKey: testPrivRSAKey1},
		{alg: jose.ECDH_ES, encKey: &ecKey.PublicKey, decKey: ecKey},
		{alg: jose.ECDH_ES_A128KW, encKey: &ecKey.PublicKey, decKey: ecKey},
		{alg: jose.PBES2_HS256_A128KW, encKey: "password", decKey: "password", pbes2: true},
	}

	for _, tc := range testCases {
		t.Run(string(tc.alg), func(t *testing.T) {
			recipient := jose.Recipient{Algorithm: tc.alg, Key: tc.encKey}
			if tc.pbes2 {
				recipient.PBES2Count = 1000
			}

			encrypter, err := jose.NewEncrypter(jose.A128GCM, recipient, (&jose.EncrypterOptions{}).WithContentType("JWT"))
			require.NoError(t, err)

			token, err := SignedAndEncrypted(signer, encrypter).Claims(Claims{Issuer: "issuer"}).Serialize()
			require.NoError(t, err)

			nested, err := ParseSignedAndEncrypted(token, []jose.KeyAlgorithm{tc.alg}, []jose.ContentEncryption{jose.A128GCM}, []jose.SignatureAlgorithm{jose.HS256})
			require.NoError(t, err, "ParseSignedAndEncrypted")

			inner, err := nested.Decrypt(tc.decKey)
			require.NoError(t, err, "Decrypt")

			var claims Claims

			if err = inner.Claims(sigKey, &claims); err != nil || claims.Issuer != "issuer" {
				require.Failf(t, "unexpected result", "Claims: got %v and issuer %q", err, claims.Issuer)
			}

			_, err = ParseEncrypted(token, []jose.KeyAlgorithm{tc.alg}, []jose.ContentEncryption{jose.A128GCM})
			assert.Error(t, err, "ParseEncrypted accepted a key algorithm which does not authenticate the sender")
		})
	}
}

// RFC 7519 Section 7.1.
func TestParseSignedRejectsUnencodedPayload(t *testing.T) {
	key := []byte("0123456789ABCDEF0123456789ABCDEF")

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: key}, (&jose.SignerOptions{}).WithBase64(false))
	require.NoError(t, err)

	obj, err := signer.Sign([]byte(`{"sub":"subject"}`))
	require.NoError(t, err)

	token, err := obj.CompactSerialize()
	require.NoError(t, err)

	_, err = ParseSigned(token, []jose.SignatureAlgorithm{jose.HS256})
	assert.ErrorIs(t, err, ErrUnencodedPayload, "ParseSigned: got %v, want %v", err, ErrUnencodedPayload)
}

func BenchmarkDecodeSignedToken(b *testing.B) {
	for i := 0; i < b.N; i++ {
		if _, err := ParseSigned(hmacSignedToken, []jose.SignatureAlgorithm{jose.HS256}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecodeEncryptedHMACToken(b *testing.B) {
	for i := 0; i < b.N; i++ {
		if _, err := ParseEncrypted(hmacEncryptedToken, []jose.KeyAlgorithm{jose.DIRECT}, []jose.ContentEncryption{jose.A128GCM}); err != nil {
			b.Fatal(err)
		}
	}
}

func TestValidateKeyEncryptionAlgorithm(t *testing.T) {
	for _, alg := range []jose.KeyAlgorithm{
		jose.RSA1_5, jose.RSA_OAEP, jose.RSA_OAEP_256, jose.RSA_OAEP_384, jose.RSA_OAEP_512,
		jose.ECDH_ES, jose.ECDH_ES_A128KW, jose.ECDH_ES_A192KW, jose.ECDH_ES_A256KW,
		jose.HPKE_0, jose.HPKE_1, jose.HPKE_2, jose.HPKE_3, jose.HPKE_4, jose.HPKE_7,
		jose.HPKE_0_KE, jose.HPKE_1_KE, jose.HPKE_2_KE, jose.HPKE_3_KE, jose.HPKE_7_KE,
		jose.HPKE_8_KE, jose.HPKE_9_KE, jose.HPKE_10_KE, jose.HPKE_12_KE, jose.HPKE_13_KE,
	} {
		err := validateKeyEncryptionAlgorithm([]jose.KeyAlgorithm{alg})
		assert.Error(t, err, "expected error for %s, got none", alg)
		assert.Contains(t, err.Error(), "asymmetric encryption algorithms not supported", "got wrong error for %s: %s", alg, err)
	}

	for _, alg := range []jose.KeyAlgorithm{
		jose.PBES2_HS256_A128KW, jose.PBES2_HS384_A192KW, jose.PBES2_HS512_A256KW,
	} {
		err := validateKeyEncryptionAlgorithm([]jose.KeyAlgorithm{alg})
		assert.Error(t, err, "expected error for %s, got none", alg)
		assert.Contains(t, err.Error(), "password-based encryption not supported", "got wrong error for %s: %s", alg, err)
	}

	for _, alg := range []jose.KeyAlgorithm{
		jose.A128KW, jose.A192KW, jose.A256KW,
		jose.A128GCMKW, jose.A192GCMKW, jose.A256GCMKW,
		jose.DIRECT,
		jose.KeyAlgorithm("XYZ"),
	} {
		err := validateKeyEncryptionAlgorithm([]jose.KeyAlgorithm{alg})
		assert.NoError(t, err, "expected success for %s, got", alg)
	}
}

func TestHMACSignedTokenRejectsInvalidSignature(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: key}, nil)
	require.NoError(t, err)

	token, err := Signed(signer).Claims(Claims{Subject: "subject"}).Serialize()
	require.NoError(t, err)

	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)

	// Flip a bit of the first signature character, which carries no unused bits, so the encoding stays canonical.
	flipped := []byte(parts[2])
	if flipped[0] == 'A' {
		flipped[0] = 'B'
	} else {
		flipped[0] = 'A'
	}

	testCases := []struct {
		name  string
		token string
		key   []byte
	}{
		{"WrongKey", token, []byte(strings.Repeat("x", 32))},
		{"TamperedSignature", parts[0] + "." + parts[1] + "." + string(flipped), key},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := ParseSigned(tc.token, []jose.SignatureAlgorithm{jose.HS256})
			require.NoError(t, err)

			var claims Claims

			assert.Error(t, parsed.Claims(tc.key, &claims))
			assert.Empty(t, claims.Subject)
		})
	}

	t.Run("ValidSignature", func(t *testing.T) {
		parsed, err := ParseSigned(token, []jose.SignatureAlgorithm{jose.HS256})
		require.NoError(t, err)

		var claims Claims

		require.NoError(t, parsed.Claims(key, &claims))
		assert.Equal(t, "subject", claims.Subject)
	})
}
