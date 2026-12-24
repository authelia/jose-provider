/*-
 * Copyright 2016 Zbigniew Mandziejewicz
 * Copyright 2016 Square, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package jwt

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
	"authelia.com/provider/jose/internal/json"
)

type testClaims struct {
	Subject string `json:"sub"`
}

func (tc1 testClaims) Equal(tc2 testClaims) bool {
	return tc1.Subject == tc2.Subject
}

type invalidMarshalClaims struct {
}

var errInvalidMarshalClaims = errors.New("failed marshaling invalid claims")

func (c invalidMarshalClaims) MarshalJSON() ([]byte, error) {
	return nil, errInvalidMarshalClaims
}

var sampleClaims = Claims{
	Subject:  "42",
	IssuedAt: NewNumericDate(time.Date(2016, 1, 1, 0, 0, 0, 0, time.UTC)),
	Issuer:   "issuer",
	Audience: Audience{"a1", "a2"},
}

type numberClaims struct {
	Int   int64   `json:"int"`
	Float float64 `json:"float"`
}

func TestIntegerAndFloatsNormalize(t *testing.T) {
	c := numberClaims{1 << 60, 12345.6789}

	normalized, err := normalize(c)
	require.NoError(t, err)

	ni, err := (normalized["int"].(json.Number)).Int64()
	require.NoError(t, err)

	nf, err := (normalized["float"].(json.Number)).Float64()
	require.NoError(t, err)

	assert.Equal(t, c.Int, ni)
	assert.Equal(t, c.Float, nf)
}

func TestBuilderCustomClaimsNonPointer(t *testing.T) {
	jwt, err := Signed(rsaSigner).Claims(testClaims{"foo"}).Serialize()
	require.NoError(t, err, "Error creating JWT.")

	parsed, err := ParseSigned(jwt, []jose.SignatureAlgorithm{jose.RS256})
	require.NoError(t, err, "Error parsing JWT.")

	out := &testClaims{}
	if assert.NoError(t, parsed.Claims(&testPrivRSAKey1.PublicKey, out), "Error unmarshaling claims.") {
		assert.Equal(t, "foo", out.Subject)
	}
}

func TestBuilderCustomClaimsPointer(t *testing.T) {
	jwt, err := Signed(rsaSigner).Claims(&testClaims{"foo"}).Serialize()
	require.NoError(t, err, "Error creating JWT.")

	parsed, err := ParseSigned(jwt, []jose.SignatureAlgorithm{jose.RS256})
	require.NoError(t, err, "Error parsing JWT.")

	out := &testClaims{}
	if assert.NoError(t, parsed.Claims(&testPrivRSAKey1.PublicKey, out), "Error unmarshaling claims.") {
		assert.Equal(t, "foo", out.Subject)
	}
}

func TestBuilderMergeClaims(t *testing.T) {
	jwt, err := Signed(rsaSigner).
		Claims(&Claims{
			Subject: "42",
		}).
		Claims(map[string]any{
			"Scopes": []string{"read:users"},
		}).
		Serialize()
	require.NoError(t, err, "Error creating JWT.")

	parsed, err := ParseSigned(jwt, []jose.SignatureAlgorithm{jose.RS256})
	require.NoError(t, err, "Error parsing JWT.")

	out := make(map[string]any)
	if assert.NoError(t, parsed.Claims(&testPrivRSAKey1.PublicKey, &out), "Error unmarshaling claims.") {
		assert.Equal(t, map[string]any{
			"sub":    "42",
			"Scopes": []any{"read:users"},
		}, out)
	}

	_, err = Signed(rsaSigner).Claims("invalid-claims").Claims(&testClaims{"foo"}).Serialize()
	assert.Equal(t, ErrInvalidClaims, err)

	_, err = Signed(rsaSigner).Claims(&invalidMarshalClaims{}).Serialize()
	assert.Equal(t, "json: error calling MarshalJSON for type *jwt.invalidMarshalClaims: failed marshaling invalid claims", err.Error())
}

func TestBuilderSignedAndEncrypted(t *testing.T) {
	encryptionKey := []byte("itsa16bytesecret" + "itsa16bytesecret")
	recipient := jose.Recipient{
		Algorithm: jose.DIRECT,
		Key:       encryptionKey,
	}
	encrypter, err := jose.NewEncrypter(jose.A128CBC_HS256, recipient, (&jose.EncrypterOptions{}).WithContentType("JWT").WithType("JWT"))
	require.NoError(t, err, "Error creating encrypter.")

	jwt1, err := SignedAndEncrypted(rsaSigner, encrypter).Claims(&testClaims{"foo"}).Token()
	require.NoError(t, err, "Error marshaling signed-then-encrypted token.")
	jwt1Serialized, err := jwt1.enc.CompactSerialize()
	require.NoError(t, err, "Error serializing signed-then-encrypted token.")
	jwt1Deserialized, err := ParseSignedAndEncrypted(jwt1Serialized,
		[]jose.KeyAlgorithm{jose.DIRECT},
		[]jose.ContentEncryption{jose.A128CBC_HS256},
		[]jose.SignatureAlgorithm{jose.RS256})
	require.NoError(t, err, "Error parsing signed-then-encrypted token.")
	if nested, err := jwt1Deserialized.Decrypt(encryptionKey); assert.NoError(t, err, "Error decrypting signed-then-encrypted token.") {
		out := &testClaims{}
		assert.NoError(t, nested.Claims(&testPrivRSAKey1.PublicKey, out))
		assert.Equal(t, testClaims{"foo"}, *out)
	}

	b := SignedAndEncrypted(rsaSigner, encrypter).Claims(&testClaims{"foo"})
	tok1, err := b.Serialize()
	if assert.NoError(t, err) {
		jwt, err := ParseSignedAndEncrypted(
			tok1,
			[]jose.KeyAlgorithm{jose.DIRECT},
			[]jose.ContentEncryption{jose.A128CBC_HS256},
			[]jose.SignatureAlgorithm{jose.RS256})
		if assert.NoError(t, err, "Error parsing signed-then-encrypted compact token.") {
			if nested, err := jwt.Decrypt(encryptionKey); assert.NoError(t, err) {
				out := &testClaims{}
				assert.NoError(t, nested.Claims(&testPrivRSAKey1.PublicKey, out))
				assert.Equal(t, testClaims{"foo"}, *out)
			}
		}
	}

	tok2, err := b.Serialize()
	if assert.NoError(t, err) {
		jwe, err := ParseSignedAndEncrypted(
			tok2,
			[]jose.KeyAlgorithm{jose.DIRECT},
			[]jose.ContentEncryption{jose.A128CBC_HS256},
			[]jose.SignatureAlgorithm{jose.RS256})
		if assert.NoError(t, err, "Error parsing signed-then-encrypted full token.") {
			expected := []jose.Header{{
				Algorithm: string(jose.DIRECT),
				ExtraHeaders: map[jose.HeaderKey]any{
					jose.HeaderType:        "JWT",
					jose.HeaderContentType: "JWT",
					"enc":                  "A128CBC-HS256",
				},
			}}
			assert.Equal(t, expected, jwe.Headers)
			if jws, err := jwe.Decrypt(encryptionKey); assert.NoError(t, err) {
				expected := []jose.Header{{
					Algorithm: string(jose.RS256),
					ExtraHeaders: map[jose.HeaderKey]any{
						jose.HeaderType: "JWT",
					},
				}}
				assert.Equal(t, expected, jws.Headers)
				out := &testClaims{}
				assert.NoError(t, jws.Claims(&testPrivRSAKey1.PublicKey, out))
				assert.Equal(t, testClaims{"foo"}, *out)
			}
		}
	}

	b2 := SignedAndEncrypted(rsaSigner, encrypter).Claims(&invalidMarshalClaims{})
	_, err = b2.Serialize()
	assert.Equal(t, "json: error calling MarshalJSON for type *jwt.invalidMarshalClaims: failed marshaling invalid claims", err.Error())
	_, err = b2.Serialize()
	assert.Equal(t, "json: error calling MarshalJSON for type *jwt.invalidMarshalClaims: failed marshaling invalid claims", err.Error())

	encrypter2, err := jose.NewEncrypter(jose.A128CBC_HS256, recipient, nil)
	require.NoError(t, err, "Error creating encrypter.")
	_, err = SignedAndEncrypted(rsaSigner, encrypter2).Serialize()
	assert.Equal(t, "go-jose/go-jose/jwt: expected content type to be JWT (cty header)", err.Error())
}

func TestBuilderHeadersSigner(t *testing.T) {
	tests := []struct {
		Keys   []*rsa.PrivateKey
		Claims any
	}{
		{
			Keys:   []*rsa.PrivateKey{testPrivRSAKey1},
			Claims: &Claims{Issuer: "foo"},
		},
		{
			Keys:   []*rsa.PrivateKey{testPrivRSAKey2},
			Claims: &Claims{Issuer: "foo"},
		},
	}

	for i, tc := range tests {
		wantKeyIDs := make([]string, len(tc.Keys))
		signingKeys := make([]jose.SigningKey, len(tc.Keys))

		for j, key := range tc.Keys {
			keyIDBytes := make([]byte, 20)
			_, err := io.ReadFull(rand.Reader, keyIDBytes)
			require.NoError(t, err, "failed to read random bytes")
			keyID := hex.EncodeToString(keyIDBytes)

			wantKeyIDs[j] = keyID
			signingKeys[j] = jose.SigningKey{
				Algorithm: jose.RS256,
				Key: &jose.JSONWebKey{
					KeyID:     keyID,
					Algorithm: string(jose.RS256),
					Key:       key,
				},
			}
		}

		signer, err := jose.NewMultiSigner(signingKeys, nil)
		if !assert.NoError(t, err, "case %d: NewMultiSigner()", i) {
			continue
		}

		var token string
		token, err = Signed(signer).Claims(tc.Claims).Serialize()
		if !assert.NoError(t, err, "case %d: failed to create token", i) {
			continue
		}
		jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.RS256})
		if !assert.NoError(t, err, "case %d: parse signed", i) {
			continue
		}
		gotKeyIDs := make([]string, len(jws.Signatures))
		for i, sig := range jws.Signatures {
			gotKeyIDs[i] = sig.Header.KeyID
		}
		sort.Strings(wantKeyIDs)
		sort.Strings(gotKeyIDs)
		assert.Equal(t, wantKeyIDs, gotKeyIDs, "case %d: wanted=%q got=%q", i, wantKeyIDs, gotKeyIDs)
	}
}

func TestBuilderHeadersEncrypter(t *testing.T) {
	key := testPrivRSAKey1
	claims := &Claims{Issuer: "foo"}

	keyIDBytes := make([]byte, 20)
	_, err := io.ReadFull(rand.Reader, keyIDBytes)
	require.NoError(t, err, "failed to read random bytes")
	keyID := hex.EncodeToString(keyIDBytes)

	wantKeyID := keyID
	recipient := jose.Recipient{
		Algorithm: jose.RSA1_5,
		Key:       key.Public(),
		KeyID:     keyID,
	}

	wantType := jose.ContentType("JWT")
	encrypter, err := jose.NewEncrypter(jose.A128CBC_HS256, recipient, (&jose.EncrypterOptions{}).WithType(wantType))
	require.NoError(t, err, "failed to create encrypter")

	token, err := Encrypted(encrypter).Claims(claims).Serialize()
	require.NoError(t, err, "failed to create token")

	jwe, err := jose.ParseEncrypted(token, []jose.KeyAlgorithm{jose.RSA1_5}, []jose.ContentEncryption{jose.A128CBC_HS256})
	if assert.NoError(t, err, "error parsing encrypted token") {
		expected := jose.Header{
			ExtraHeaders: map[jose.HeaderKey]any{
				jose.HeaderType: string(wantType),
				"enc":           "A128CBC-HS256",
			},
			Algorithm: string(jose.RSA1_5),
			KeyID:     wantKeyID,
		}
		assert.Equal(t, expected, jwe.Header)
	}
}

// RFC 7519 Section 7.1.
func TestBuilderRejectsUnencodedPayloadSigner(t *testing.T) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: sharedKey}, (&jose.SignerOptions{}).WithBase64(false))
	require.NoError(t, err)

	encrypter, err := jose.NewEncrypter(jose.A128GCM, jose.Recipient{Algorithm: jose.DIRECT, Key: sharedEncryptionKey}, (&jose.EncrypterOptions{}).WithContentType("JWT"))
	require.NoError(t, err)

	_, err = Signed(signer).Claims(&testClaims{"foo"}).Serialize()
	assert.ErrorIs(t, err, ErrUnencodedPayload)

	_, err = SignedAndEncrypted(signer, encrypter).Claims(&testClaims{"foo"}).Serialize()
	assert.ErrorIs(t, err, ErrUnencodedPayload)
}

func TestBuilderRejectsClaimsTheParserRejects(t *testing.T) {
	signer := mustMakeSigner(jose.HS256, sharedKey)

	testCases := []struct {
		name   string
		claims any
	}{
		{"DuplicateKeys", map[string]any{"ext": json.RawMessage(`{"a":1,"a":2}`)}},
		{"TooDeep", map[string]any{"ext": json.RawMessage(strings.Repeat("[", 10000) + strings.Repeat("]", 10000))}},
		{"ExpiryString", map[string]any{"exp": "123"}},
		{"IssuerNumber", map[string]any{"iss": 1}},
		{"AudienceNumber", map[string]any{"aud": 1}},
		{"AudienceNull", map[string]any{"aud": nil}},
		{"ExpiryStringInStruct", struct {
			Expiry string `json:"exp"`
		}{"123"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Signed(signer).Claims(tc.claims).Serialize()
			assert.Error(t, err)
		})
	}
}

// builderUnderTest gives the signed, encrypted, and nested builders one shape, as Builder and NestedBuilder differ in
// their return types.
type builderUnderTest struct {
	claims    func(any) builderUnderTest
	skip      func() builderUnderTest
	token     func() (func(any) (map[string]json.RawMessage, error), error)
	serialize func() (string, error)
}

func wrapBuilder(b Builder) builderUnderTest {
	return builderUnderTest{
		claims: func(i any) builderUnderTest { return wrapBuilder(b.Claims(i)) },
		skip:   func() builderUnderTest { return wrapBuilder(b.UnsafeSkipClaimsValidation()) },
		token: func() (func(any) (map[string]json.RawMessage, error), error) {
			token, err := b.Token()
			if err != nil {
				return nil, err
			}

			return func(key any) (map[string]json.RawMessage, error) {
				out := map[string]json.RawMessage{}
				err := token.Claims(key, &out)

				return out, err
			}, nil
		},
		serialize: b.Serialize,
	}
}

func wrapNestedBuilder(b NestedBuilder) builderUnderTest {
	return builderUnderTest{
		claims: func(i any) builderUnderTest { return wrapNestedBuilder(b.Claims(i)) },
		skip:   func() builderUnderTest { return wrapNestedBuilder(b.UnsafeSkipClaimsValidation()) },
		token: func() (func(any) (map[string]json.RawMessage, error), error) {
			// A nested token cannot be decrypted without serializing it, so there are no claims to read back.
			_, err := b.Token()

			return nil, err
		},
		serialize: b.Serialize,
	}
}

type builderKind struct {
	name     string
	build    func() builderUnderTest
	tokenKey any
	payload  func(t *testing.T, serialized string) string
}

func builderKinds(t *testing.T) []builderKind {
	t.Helper()

	key := []byte("0123456789abcdef")
	keyAlgs := []jose.KeyAlgorithm{jose.DIRECT}
	encAlgs := []jose.ContentEncryption{jose.A128GCM}
	sigAlgs := []jose.SignatureAlgorithm{jose.HS256}

	encrypter, err := jose.NewEncrypter(jose.A128GCM, jose.Recipient{Algorithm: jose.DIRECT, Key: key}, nil)
	require.NoError(t, err)

	nestedEncrypter, err := jose.NewEncrypter(jose.A128GCM, jose.Recipient{Algorithm: jose.DIRECT, Key: key}, (&jose.EncrypterOptions{}).WithContentType("JWT"))
	require.NoError(t, err)

	signedPayload := func(t *testing.T, serialized string) string {
		t.Helper()

		parsed, err := jose.ParseSignedCompact(serialized, sigAlgs)
		require.NoError(t, err)

		payload, err := parsed.Verify(sharedKey)
		require.NoError(t, err)

		return string(payload)
	}

	decrypt := func(t *testing.T, serialized string) string {
		t.Helper()

		parsed, err := jose.ParseEncryptedCompact(serialized, keyAlgs, encAlgs)
		require.NoError(t, err)

		plaintext, err := parsed.Decrypt(key)
		require.NoError(t, err)

		return string(plaintext)
	}

	return []builderKind{
		{
			name:     "Signed",
			build:    func() builderUnderTest { return wrapBuilder(Signed(hmacSigner)) },
			tokenKey: sharedKey,
			payload:  signedPayload,
		},
		{
			name:     "Encrypted",
			build:    func() builderUnderTest { return wrapBuilder(Encrypted(encrypter)) },
			tokenKey: key,
			payload:  decrypt,
		},
		{
			name:  "SignedAndEncrypted",
			build: func() builderUnderTest { return wrapNestedBuilder(SignedAndEncrypted(hmacSigner, nestedEncrypter)) },
			payload: func(t *testing.T, serialized string) string {
				t.Helper()

				return signedPayload(t, decrypt(t, serialized))
			},
		},
	}
}

func malformedClaims() []struct {
	name    string
	claims  map[string]any
	literal string
	wantErr error
} {
	return []struct {
		name    string
		claims  map[string]any
		literal string
		wantErr error
	}{
		{"StringExpiry", map[string]any{"exp": "123"}, `"exp":"123"`, ErrUnmarshalNumericDate},
		{"StringIssuedAt", map[string]any{"iat": "123"}, `"iat":"123"`, ErrUnmarshalNumericDate},
		{"ExpiryAboveInt64", map[string]any{"exp": json.Number("9223372036854775808")}, `"exp":9223372036854775808`, ErrNumericDateOutOfRange},
	}
}

func TestBuilderValidatesClaimsByDefault(t *testing.T) {
	for _, kind := range builderKinds(t) {
		for _, tc := range malformedClaims() {
			t.Run(kind.name+"/"+tc.name, func(t *testing.T) {
				_, err := kind.build().claims(tc.claims).serialize()
				assert.ErrorIs(t, err, ErrInvalidClaims)
				assert.ErrorIs(t, err, tc.wantErr)

				_, err = kind.build().claims(tc.claims).token()
				assert.ErrorIs(t, err, ErrInvalidClaims)
				assert.ErrorIs(t, err, tc.wantErr)
			})
		}
	}
}

func TestBuilderUnsafeSkipClaimsValidation(t *testing.T) {
	extra := map[string]any{"sub": "subject"}

	orders := []struct {
		name  string
		apply func(b builderUnderTest, claims any) builderUnderTest
	}{
		{"BeforeClaims", func(b builderUnderTest, c any) builderUnderTest { return b.skip().claims(c) }},
		{"AfterClaims", func(b builderUnderTest, c any) builderUnderTest { return b.claims(c).skip() }},
		{"BeforeMultipleClaims", func(b builderUnderTest, c any) builderUnderTest { return b.skip().claims(extra).claims(c) }},
		{"BetweenClaims", func(b builderUnderTest, c any) builderUnderTest { return b.claims(extra).skip().claims(c) }},
		{"AfterMultipleClaims", func(b builderUnderTest, c any) builderUnderTest { return b.claims(c).claims(extra).skip() }},
	}

	for _, kind := range builderKinds(t) {
		for _, tc := range malformedClaims() {
			for _, order := range orders {
				t.Run(kind.name+"/"+tc.name+"/"+order.name, func(t *testing.T) {
					b := order.apply(kind.build(), tc.claims)

					serialized, err := b.serialize()
					require.NoError(t, err)
					assert.Contains(t, kind.payload(t, serialized), tc.literal)

					read, err := b.token()
					require.NoError(t, err)

					if read == nil {
						return
					}

					got, err := read(kind.tokenKey)
					require.NoError(t, err)

					name, value, _ := strings.Cut(tc.literal, ":")
					assert.Equal(t, value, string(got[strings.Trim(name, `"`)]))
				})
			}
		}
	}
}

func TestBuilderUnsafeSkipClaimsValidationDoesNotChangeOriginal(t *testing.T) {
	malformed := map[string]any{"exp": "123"}

	for _, kind := range builderKinds(t) {
		t.Run(kind.name, func(t *testing.T) {
			original := kind.build().claims(malformed)
			derived := original.skip()

			_, err := derived.serialize()
			require.NoError(t, err)

			_, err = original.serialize()
			assert.ErrorIs(t, err, ErrInvalidClaims)

			_, err = original.claims(map[string]any{"sub": "subject"}).serialize()
			assert.ErrorIs(t, err, ErrInvalidClaims)

			empty := kind.build()
			_ = empty.skip()

			_, err = empty.claims(malformed).serialize()
			assert.ErrorIs(t, err, ErrInvalidClaims)

			_, err = derived.claims(map[string]any{"sub": "subject"}).serialize()
			assert.NoError(t, err)
		})
	}
}

// The opt-out covers one check. Anything else which stops a token being built still applies.
func TestBuilderUnsafeSkipClaimsValidationPreservesOtherErrors(t *testing.T) {
	outOfRange := NumericDate(math.MaxInt64)

	testCases := []struct {
		name    string
		claims  any
		wantErr error
		message string
	}{
		{name: "Unmarshalable", claims: map[string]any{"ext": make(chan int)}, message: "unsupported type"},
		{name: "MarshalerFailure", claims: &invalidMarshalClaims{}, message: "failed marshaling invalid claims"},
		{name: "NonObject", claims: "invalid-claims", wantErr: ErrInvalidClaims},
		{name: "NumericDateOutOfRange", claims: Claims{Expiry: &outOfRange}, wantErr: ErrNumericDateOutOfRange},
	}

	for _, kind := range builderKinds(t) {
		for _, tc := range testCases {
			t.Run(kind.name+"/"+tc.name, func(t *testing.T) {
				for _, b := range []builderUnderTest{kind.build().skip().claims(tc.claims), kind.build().claims(tc.claims).skip()} {
					_, err := b.serialize()
					require.Error(t, err)

					_, tokenErr := b.token()
					require.Error(t, tokenErr)

					if tc.wantErr != nil {
						assert.ErrorIs(t, err, tc.wantErr)
						assert.ErrorIs(t, tokenErr, tc.wantErr)
					}

					assert.ErrorContains(t, err, tc.message)
				}
			})
		}
	}

	key := []byte("0123456789abcdef")
	unencoded := mustMakeSignerWithOptions(t, (&jose.SignerOptions{}).WithBase64(false))

	encrypter, err := jose.NewEncrypter(jose.A128GCM, jose.Recipient{Algorithm: jose.DIRECT, Key: key}, nil)
	require.NoError(t, err)

	nestedEncrypter, err := jose.NewEncrypter(jose.A128GCM, jose.Recipient{Algorithm: jose.DIRECT, Key: key}, (&jose.EncrypterOptions{}).WithContentType("JWT"))
	require.NoError(t, err)

	constructors := []struct {
		name    string
		build   func() builderUnderTest
		wantErr error
	}{
		{"SignedUnencoded", func() builderUnderTest { return wrapBuilder(Signed(unencoded)) }, ErrUnencodedPayload},
		{"NestedUnencoded", func() builderUnderTest { return wrapNestedBuilder(SignedAndEncrypted(unencoded, nestedEncrypter)) }, ErrUnencodedPayload},
		{"NestedContentType", func() builderUnderTest { return wrapNestedBuilder(SignedAndEncrypted(hmacSigner, encrypter)) }, ErrInvalidContentType},
	}

	claims := map[string]any{"sub": "subject"}

	for _, tc := range constructors {
		t.Run(tc.name, func(t *testing.T) {
			for _, b := range []builderUnderTest{tc.build().skip(), tc.build().skip().claims(claims), tc.build().claims(claims).skip()} {
				_, err := b.serialize()
				assert.ErrorIs(t, err, tc.wantErr)

				_, err = b.token()
				assert.ErrorIs(t, err, tc.wantErr)
			}
		})
	}
}

func mustMakeSignerWithOptions(t *testing.T, opts *jose.SignerOptions) jose.Signer {
	t.Helper()

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: sharedKey}, opts)
	require.NoError(t, err)

	return signer
}

func TestBuilderNilAudienceRoundTrips(t *testing.T) {
	signer := mustMakeSigner(jose.HS256, sharedKey)

	claims := struct {
		Audience Audience `json:"aud"`
	}{}

	raw, err := Signed(signer).Claims(claims).Serialize()
	require.NoError(t, err)

	token, err := ParseSigned(raw, []jose.SignatureAlgorithm{jose.HS256})
	require.NoError(t, err)

	var out Claims

	require.NoError(t, token.Claims(sharedKey, &out))
	assert.Len(t, out.Audience, 0)
}

func BenchmarkMapClaims(b *testing.B) {
	m := map[string]any{
		"sub": "42",
		"iat": 1451606400,
		"iss": "issuer",
		"aud": []string{"a1", "a2"},
	}

	for i := 0; i < b.N; i++ {
		Signed(rsaSigner).Claims(m)
	}
}

func BenchmarkStructClaims(b *testing.B) {
	for i := 0; i < b.N; i++ {
		Signed(rsaSigner).Claims(sampleClaims)
	}
}

func BenchmarkSignedSerializeRSA(b *testing.B) {
	tb := Signed(rsaSigner).Claims(sampleClaims)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := tb.Serialize(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSignedSerializeSHA(b *testing.B) {
	tb := Signed(hmacSigner).Claims(sampleClaims)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := tb.Serialize(); err != nil {
			b.Fatal(err)
		}
	}
}

func mustUnmarshalRSA(data string) *rsa.PrivateKey {
	block, _ := pem.Decode([]byte(data))
	if block == nil {
		panic("failed to decode PEM data")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		panic("failed to parse RSA key: " + err.Error())
	}
	if key, ok := key.(*rsa.PrivateKey); ok {
		return key
	}
	panic("key is not of type *rsa.PrivateKey")
}

func mustMakeSigner(alg jose.SignatureAlgorithm, k any) jose.Signer {
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: k}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		panic("failed to create signer:" + err.Error())
	}

	return sig
}

var (
	sharedKey           = []byte("0102030405060708090A0B0C0D0E0F10")
	sharedEncryptionKey = []byte("itsa16bytesecret")

	testPrivRSAKey1 = mustUnmarshalRSA(`-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDIHBvDHAr7jh8h
xaqBCl11fjI9YZtdC5b3HtXTXZW3c2dIOImNUjffT8POP6p5OpzivmC1om7iOyuZ
3nJjC9LT3zqqs3f2i5d4mImxEuqG6uWdryFfkp0uIv5VkjVO+iQWd6pDAPGP7r1Z
foXCleyCtmyNH4JSkJneNPOk/4BxO8vcvRnCMT/Gv81IT6H+OQ6OovWOuJr8RX9t
1wuCjC9ezZxeI9ONffhiO5FMrVh5H9LJTl3dPOVa4aEcOvgd45hBmvxAyXqf8daE
6Kl2O7vQ4uwgnSTVXYIIjCjbepuersApIMGx/XPSgiU1K3Xtah/TBvep+S3VlwPc
q/QH25S9AgMBAAECggEAe+y8XKYfPw4SxY1uPB+5JSwT3ON3nbWxtjSIYy9Pqp5z
Vcx9kuFZ7JevQSk4X38m7VzM8282kC/ono+d8yy9Uayq3k/qeOqV0X9Vti1qxEbw
ECkG1/MqGApfy4qSLOjINInDDV+mOWa2KJgsKgdCwuhKbVMYGB2ozG2qfYIlfvlY
vLcBEpGWmswJHNmkcjTtGFIyJgPbsI6ndkkOeQbqQKAaadXtG1xUzH+vIvqaUl/l
AkNf+p4qhPkHsoAWXf1qu9cYa2T8T+mEo79AwlgVC6awXQWNRTiyClDJC7cu6NBy
ZHXCLFMbalzWF9qeI2OPaFX2x3IBWrbyDxcJ4TSdQQKBgQD/Fp/uQonMBh1h4Vi4
HlxZdqSOArTitXValdLFGVJ23MngTGV/St4WH6eRp4ICfPyldsfcv6MZpNwNm1Rn
lB5Gtpqpby1dsrOSfvVbY7U3vpLnd8+hJ/lT5zCYt5Eor46N6iWRkYWzNe4PixiF
z1puGUvFCbZdeeACVrPLmW3JKQKBgQDI0y9WTf8ezKPbtap4UEE6yBf49ftohVGz
p4iD6Ng1uqePwKahwoVXKOc179CjGGtW/UUBORAoKRmxdHajHq6LJgsBxpaARz21
COPy99BUyp9ER5P8vYn63lC7Cpd/K7uyMjaz1DAzYBZIeVZHIw8O9wuGNJKjRFy9
SZyD3V0ddQKBgFMdohrWH2QVEfnUnT3Q1rJn0BJdm2bLTWOosbZ7G72TD0xAWEnz
sQ1wXv88n0YER6X6YADziEdQykq8s/HT91F/KkHO8e83zP8M0xFmGaQCOoelKEgQ
aFMIX3NDTM7+9OoUwwz9Z50PE3SJFAJ1n7eEEoYvNfabQXxBl+/dHEKRAoGAPEvU
EaiXacrtg8EWrssB2sFLGU/ZrTciIbuybFCT4gXp22pvXXAHEvVP/kzDqsRhLhwb
BNP6OuSkNziNikpjA5pngZ/7fgZly54gusmW/m5bxWdsUl0iOXVYbeAvPlqGH2me
LP4Pfs1hw17S/cbT9Z1NE31jbavP4HFikeD73SUCgYEArQfuudml6ei7XZ1Emjq8
jZiD+fX6e6BD/ISatVnuyZmGj9wPFsEhY2BpLiAMQHMDIvH9nlKzsFvjkTPB86qG
jCh3D67Os8eSBk5uRC6iW3Fc4DXvB5EFS0W9/15Sl+V5vXAcrNMpYS82OTSMG2Gt
b9Ym/nxaqyTu0PxajXkKm5Q=
-----END PRIVATE KEY-----`)

	testPrivRSAKey2 = mustUnmarshalRSA(`-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCxJ09jkXZ5Okyq
FrEKrs+GTzZRvoLziyzDTIZLJC6BVryau4gaFjuBG+pnm4z53oDP0XVnjFsx1mBw
R6RHeXlXbxLXsMfJpMzU9I2SRen9DokpD187CAnjLOoN9QRl1h8CA+sqR5Jw9mdl
mdaBKC99M9QYAPK3vGNfPC4soo8LDSBiemmt5raL4WSfoYh/6qg5rHUTymY28uxV
ew3I9Yp+3ltIw+WlRDtW5l+MM5CSUofjj2zcgcG3LEuPtvyZ+CSObxxcZZugm9zc
JdiazNyUxtX8yAj3Xg8Hde0jt0QDXv7A+U0KMVi9lX6PJEaNj4tOhOmQhJVMzAyr
1W/bifZVAgMBAAECggEAduKnn21GMZLTUi4KP94SvNK55F/Sp7hVoPbhBNpSL1BT
IBAMBV24LyvZwhAcqq8MiOrLPGNv6+EvNQqPD7xQl0GeRouHeCYVpDA+NdSfc8jm
eVysjwQVBpTkudsdSW5JvuN8VRJVD2P8/a0gy+p4/C/k/Prd6DoQAiBz6FZrYoEd
iYgIegHOMXWd4vzO3ENOWSIUI6ci7Aro+Y0Z75kfiVokAGhUcFgrZ58E82fBYh8I
cxO20oMnucGrLicQzj536jx4wX3Cdd4jr9UVEJ9ZII1ldlp03nZlFLXqJH1547Aq
ZM+3vVcBGoJ8T9ZQ4VDAL++0K2DLC9JkTARAYCEi/QKBgQDebIc1+2zblhQtVQ/e
IbEErZcB7v+TkUoRoBfR0lj7bKBFJgRe37fgu1xf95/s63okdnOw/OuQqtGmgx/J
TL3yULBdNcwTCRm41t+cqoGymjK0VRbqk6CWBId0E3r5TaCVWedk2JI2XwTvIJ1A
eDiqfJeDHUD44yaonwbysj9ZDwKBgQDL5VQfTppVaJk2PXNwhAkRQklZ8RFmt/7p
yA3dddQNdwMk4Fl8F7QuO1gBxDiHdnwIrlEOz6fTsM3LwIS+Q12P1vYFIhpo7HDB
wvjfMwCPxBIS4jI28RgcAf0VbZ/+CHAm6bb9iDwsjXhh1J5oOm5VKnju6/rPH/QY
+md40pnSWwKBgBnKPbdNquafNUG4XjmkcHEZa6wGuU20CAGZLYnfuP+WLdM2wET7
7cc6ElDyVnHTL/twXKPF/85rcBm9lH7zzgZ9wqVcKoh+gqQDDjSNNLKv3Hc6cojK
i1E5vzb/Vz/290q5/PGdhv6U7+6GOpWSGwfxoGPMjY8OT5o3rkeP0XaTAoGBALLR
GQmr4eZtqZDMK+XNpjYgsDvVE7HGRCW7cY17vNFiQruglloiX778BJ7n+7uxye3D
EwuuSj15ncLHwKMsaW2w1GqEEi1azzjfSWxWSnPLPR6aifdtUfueMtsMHXio5dL6
vaV0SXG5UI5b7eDy/bhrW0wOYRQtreIKGZz49jZpAoGBAIvxYngkLwmq6g6MmnAc
YK4oT6YAm2wfSy2mzpEQP5r1igp1rN7T46o7FMUPDLS9wK3ESAaIYe01qT6Yftcc
5qF+yiOGDTr9XQiHwe4BcyrNEMfUjDhDU5ao2gH8+t1VGr1KspLsUNbedrJwZsY4
UCZVKEEDHzKfLO/iBgKjJQF7
-----END PRIVATE KEY-----`)

	rsaSigner  = mustMakeSigner(jose.RS256, testPrivRSAKey1)
	hmacSigner = mustMakeSigner(jose.HS256, sharedKey)
)

// RFC 7519 Section 5.2 recommends "JWT" for the "cty" of a nested token, and RFC 7515 Section 4.1.10 makes the value
// a media type, which compares case-insensitively. The parser accepted it in any case and from any string, but the
// builder required a jose.ContentType of exactly "JWT", so an encrypter carrying a plain string or "jwt" was refused
// although the token it produced would have parsed.
func TestBuilderSignedAndEncryptedAcceptsContentTypeInAnyForm(t *testing.T) {
	encryptionKey := []byte("itsa16bytesecret" + "itsa16bytesecret")
	recipient := jose.Recipient{Algorithm: jose.DIRECT, Key: encryptionKey}

	testCases := []struct {
		name  string
		opts  *jose.EncrypterOptions
		valid bool
	}{
		{"ShouldAcceptContentType", (&jose.EncrypterOptions{}).WithContentType("JWT"), true},
		{"ShouldAcceptLowercaseContentType", (&jose.EncrypterOptions{}).WithContentType("jwt"), true},
		{"ShouldAcceptPlainString", (&jose.EncrypterOptions{}).WithHeader(jose.HeaderContentType, "JWT"), true},
		{"ShouldAcceptMediaType", (&jose.EncrypterOptions{}).WithContentType("application/jwt"), true},
		{"ShouldAcceptMediaTypeInAnyCase", (&jose.EncrypterOptions{}).WithContentType("Application/JWT"), true},
		{"ShouldRejectOtherContentType", (&jose.EncrypterOptions{}).WithContentType("application/json"), false},
		{"ShouldRejectOtherMediaTypeTree", (&jose.EncrypterOptions{}).WithContentType("text/jwt"), false},
		{"ShouldRejectPrefixRepeated", (&jose.EncrypterOptions{}).WithContentType("application/application/jwt"), false},
		{"ShouldRejectMissingContentType", nil, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			encrypter, err := jose.NewEncrypter(jose.A128CBC_HS256, recipient, tc.opts)
			require.NoError(t, err)

			serialized, err := SignedAndEncrypted(rsaSigner, encrypter).Claims(&testClaims{"foo"}).Serialize()

			if !tc.valid {
				assert.ErrorIs(t, err, ErrInvalidContentType)

				return
			}

			require.NoError(t, err)

			parsed, err := ParseSignedAndEncrypted(serialized,
				[]jose.KeyAlgorithm{jose.DIRECT},
				[]jose.ContentEncryption{jose.A128CBC_HS256},
				[]jose.SignatureAlgorithm{jose.RS256})
			require.NoError(t, err)

			nested, err := parsed.Decrypt(encryptionKey)
			require.NoError(t, err)

			out := &testClaims{}
			require.NoError(t, nested.Claims(&testPrivRSAKey1.PublicKey, out))
			assert.Equal(t, testClaims{"foo"}, *out)
		})
	}
}
