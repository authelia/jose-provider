// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"encoding/base64"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose/internal/json"
)

var hpkeIntegratedAlgs = []KeyAlgorithm{HPKE_0, HPKE_1, HPKE_2, HPKE_3, HPKE_4, HPKE_7}

// newHPKEIntegratedTestKey returns a private JWK for alg.
func newHPKEIntegratedTestKey(t *testing.T, alg KeyAlgorithm) JSONWebKey {
	t.Helper()

	jwk := JSONWebKey{KeyID: "kid", Algorithm: string(alg), Use: "enc"}

	switch alg {
	case HPKE_0, HPKE_7:
		jwk.Key = newHPKETestECKey(t, elliptic.P256())
	case HPKE_1:
		jwk.Key = newHPKETestECKey(t, elliptic.P384())
	case HPKE_2:
		jwk.Key = newHPKETestECKey(t, elliptic.P521())
	default:
		jwk.Key = newX25519TestKey(t)
	}

	return jwk
}

func newHPKEIntegratedTestToken(t *testing.T, jwk JSONWebKey, aad []byte) *JSONWebEncryption {
	t.Helper()

	encrypter, err := NewEncrypter("", Recipient{Algorithm: KeyAlgorithm(jwk.Algorithm), Key: jwk.Public()}, nil)
	require.NoError(t, err)

	obj, err := encrypter.EncryptWithAuthData([]byte("plaintext"), aad)
	require.NoError(t, err)

	return obj
}

// TestHPKEIntegratedVectors uses the vectors of draft-ietf-jose-hpke-encrypt-22 Appendix A, unfolded.
func TestHPKEIntegratedVectors(t *testing.T) {
	data, err := os.ReadFile("test/fixtures/draft-ietf-jose-hpke-encrypt-22/integrated.json")
	require.NoError(t, err)

	var vectors []hpkeVector
	require.NoError(t, json.Unmarshal(data, &vectors))
	require.Len(t, vectors, len(hpkeIntegratedAlgs))

	const plaintext = "You can trust us to stick with you through thick and thin"

	for i, vector := range vectors {
		t.Run(string(vector.Alg), func(t *testing.T) {
			require.Equal(t, hpkeIntegratedAlgs[i], vector.Alg)

			var key JSONWebKey
			require.NoError(t, json.Unmarshal(vector.JWK, &key))

			thumbprint, err := key.Thumbprint(crypto.SHA256)
			require.NoError(t, err)
			assert.Equal(t, key.KeyID, base64.RawURLEncoding.EncodeToString(thumbprint))

			compact, err := ParseEncryptedCompact(vector.Compact, []KeyAlgorithm{vector.Alg}, nil)
			require.NoError(t, err)
			out, err := compact.Decrypt(key)
			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(string(out), plaintext), "%q", out)

			flattened, err := ParseEncryptedJSON(string(vector.Flattened), []KeyAlgorithm{vector.Alg}, nil)
			require.NoError(t, err)
			out, err = flattened.Decrypt(&JSONWebKeySet{Keys: []JSONWebKey{key}})
			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(string(out), plaintext), "%q", out)
			assert.Equal(t, "The Fellowship of the Ring", string(flattened.GetAuthData()))
		})
	}
}

func TestHPKEIntegratedRoundTrip(t *testing.T) {
	for _, alg := range hpkeIntegratedAlgs {
		for _, compression := range []CompressionAlgorithm{NONE, DEFLATE} {
			t.Run(string(alg)+"/"+string(compression), func(t *testing.T) {
				jwk := newHPKEIntegratedTestKey(t, alg)

				opts := (&EncrypterOptions{Compression: compression}).WithType("JWT").WithHeader("custom", "value")
				encrypter, err := NewEncrypter("", Recipient{Algorithm: alg, Key: jwk.Public()}, opts)
				require.NoError(t, err)
				assert.Equal(t, *opts, encrypter.Options())

				obj, err := encrypter.Encrypt([]byte("plaintext"))
				require.NoError(t, err)
				token, err := obj.CompactSerialize()
				require.NoError(t, err)

				parts := strings.Split(token, ".")
				require.Len(t, parts, 5)
				assert.NotEmpty(t, parts[1])
				assert.Empty(t, parts[2])
				assert.Empty(t, parts[4])

				header, err := base64.RawURLEncoding.DecodeString(parts[0])
				require.NoError(t, err)

				var members map[string]any
				require.NoError(t, json.Unmarshal(header, &members))
				assert.Equal(t, string(alg), members["alg"])
				assert.Equal(t, "value", members["custom"])
				assert.NotContains(t, members, "enc")
				assert.NotContains(t, members, "ek")

				parsed, err := ParseEncryptedCompact(token, []KeyAlgorithm{alg}, nil)
				require.NoError(t, err)
				assert.Equal(t, "kid", parsed.Header.KeyID)

				for _, key := range []any{jwk, &jwk, jwk.Key, &JSONWebKeySet{Keys: []JSONWebKey{newHPKEIntegratedTestKey(t, alg), jwk}}} {
					out, err := parsed.Decrypt(key)
					require.NoError(t, err, "%T", key)
					assert.Equal(t, "plaintext", string(out))

					index, multiHeader, out, err := parsed.DecryptMulti(key)
					require.NoError(t, err, "%T", key)
					assert.Equal(t, 0, index)
					assert.Equal(t, string(alg), multiHeader.Algorithm)
					assert.Equal(t, "plaintext", string(out))
				}

				_, err = parsed.Decrypt(newHPKEIntegratedTestKey(t, alg))
				assert.ErrorIs(t, err, ErrCryptoFailure)

				obj, err = encrypter.EncryptWithAuthData([]byte("plaintext"), []byte("aad"))
				require.NoError(t, err)
				_, err = obj.CompactSerialize()
				assert.ErrorIs(t, err, ErrNotSupported)

				parsed, err = ParseEncryptedJSON(obj.FullSerialize(), []KeyAlgorithm{alg, RSA_OAEP}, []ContentEncryption{A128GCM})
				require.NoError(t, err)
				out, err := parsed.Decrypt(jwk)
				require.NoError(t, err)
				assert.Equal(t, "plaintext", string(out))
				assert.Equal(t, "aad", string(parsed.GetAuthData()))
			})
		}
	}
}

// TestHPKEIntegratedIndependentDecrypt opens a message this package encrypted with crypto/hpke alone.
func TestHPKEIntegratedIndependentDecrypt(t *testing.T) {
	key := newX25519TestKey(t)
	token := newHPKEIntegratedTestToken(t, JSONWebKey{Key: key, Algorithm: string(HPKE_4)}, nil)

	compact, err := token.CompactSerialize()
	require.NoError(t, err)

	parts := strings.Split(compact, ".")
	encapsulated, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	ciphertext, err := base64.RawURLEncoding.DecodeString(parts[3])
	require.NoError(t, err)

	private, err := hpke.NewDHKEMPrivateKey(key)
	require.NoError(t, err)
	receiver, err := hpke.NewRecipient(encapsulated, private, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), nil)
	require.NoError(t, err)
	plaintext, err := receiver.Open([]byte(parts[0]), ciphertext)
	require.NoError(t, err)
	assert.Equal(t, "plaintext", string(plaintext))
}

func TestHPKEIntegratedEmptyValues(t *testing.T) {
	jwk := newHPKEIntegratedTestKey(t, HPKE_0)
	encrypter, err := NewEncrypter("", Recipient{Algorithm: HPKE_0, Key: jwk.Public()}, nil)
	require.NoError(t, err)

	// An empty AAD value is an absent one, so it can still be serialized compactly.
	obj, err := encrypter.EncryptWithAuthData(nil, []byte{})
	require.NoError(t, err)
	token, err := obj.CompactSerialize()
	require.NoError(t, err)

	parsed, err := ParseEncryptedCompact(token, []KeyAlgorithm{HPKE_0}, nil)
	require.NoError(t, err)
	out, err := parsed.Decrypt(jwk)
	require.NoError(t, err)
	assert.Empty(t, out)
}

func TestHPKEIntegratedEncrypterRejects(t *testing.T) {
	ec, x25519 := newHPKETestECKey(t, elliptic.P256()), newX25519TestKey(t)

	p256, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)

	for name, recipient := range map[string]Recipient{
		"ShouldRejectOtherCurve":     {Algorithm: HPKE_1, Key: &ec.PublicKey},
		"ShouldRejectECForX25519":    {Algorithm: HPKE_3, Key: &ec.PublicKey},
		"ShouldRejectX25519ForEC":    {Algorithm: HPKE_0, Key: x25519.PublicKey()},
		"ShouldRejectNISTECDH":       {Algorithm: HPKE_0, Key: p256.PublicKey()},
		"ShouldRejectPrivateKey":     {Algorithm: HPKE_0, Key: ec},
		"ShouldRejectNilKey":         {Algorithm: HPKE_0, Key: nil},
		"ShouldRejectNilEC":          {Algorithm: HPKE_0, Key: (*ecdsa.PublicKey)(nil)},
		"ShouldRejectNilX25519":      {Algorithm: HPKE_3, Key: (*ecdh.PublicKey)(nil)},
		"ShouldRejectNilJWK":         {Algorithm: HPKE_0, Key: (*JSONWebKey)(nil)},
		"ShouldRejectRSA":            {Algorithm: HPKE_0, Key: &rsaTestKey.PublicKey},
		"ShouldRejectSymmetric":      {Algorithm: HPKE_0, Key: []byte("secret")},
		"ShouldRejectPostQuantumKey": {Algorithm: HPKE_0, Key: newHPKETestKey(t, HPKE_8_KE).PublicKey()},
		"ShouldRejectKeyEncryption":  {Algorithm: HPKE_0, Key: JSONWebKey{Key: &ec.PublicKey, Algorithm: string(HPKE_0_KE)}},
		"ShouldRejectSignatureUse":   {Algorithm: HPKE_0, Key: JSONWebKey{Key: &ec.PublicKey, Use: "sig"}},
		"ShouldRejectKeyOps":         {Algorithm: HPKE_0, Key: JSONWebKey{Key: &ec.PublicKey, KeyOps: []string{"wrapKey"}}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewEncrypter("", recipient, nil)
			assert.Error(t, err)
		})
	}

	valid := Recipient{Algorithm: HPKE_0, Key: &ec.PublicKey}

	_, err = NewEncrypter(A128GCM, valid, nil)
	assert.ErrorIs(t, err, ErrUnsupportedAlgorithm)

	// An algorithm which does need a content encryption algorithm must still be refused without one.
	_, err = NewEncrypter("", Recipient{Algorithm: HPKE_0_KE, Key: &ec.PublicKey}, nil)
	assert.ErrorIs(t, err, ErrUnsupportedAlgorithm)

	for _, enc := range []ContentEncryption{"", A128GCM} {
		_, err = NewMultiEncrypter(enc, []Recipient{valid}, nil)
		assert.Error(t, err)
	}

	for _, name := range []HeaderKey{"alg", "enc", "zip", "crit", "ek", "psk_id"} {
		_, err = NewEncrypter("", valid, (&EncrypterOptions{}).WithHeader(name, "AAAA"))
		assert.ErrorIs(t, err, ErrReservedHeaderParameter, "%s", name)

		// The options share their headers with the encrypter, so one may also be added later.
		opts := (&EncrypterOptions{}).WithType("JWT")
		encrypter, err := NewEncrypter("", valid, opts)
		require.NoError(t, err)
		opts.WithHeader(name, "AAAA")

		_, err = encrypter.Encrypt([]byte("plaintext"))
		assert.ErrorIs(t, err, ErrReservedHeaderParameter, "%s", name)
	}
}

func TestHPKEIntegratedParseRejects(t *testing.T) {
	jwk := newHPKEIntegratedTestKey(t, HPKE_0)
	token := newHPKEIntegratedTestToken(t, jwk, nil).FullSerialize()

	encode := func(header string) string { return base64.RawURLEncoding.EncodeToString([]byte(header)) }

	testCases := []struct {
		name   string
		modify func(msg map[string]any)
		err    string
	}{
		{"ShouldAcceptUnmodified", func(map[string]any) {}, ""},
		{"ShouldAcceptEmptyIVAndTag", func(m map[string]any) { m["iv"], m["tag"] = "", "" }, ""},
		{"ShouldAcceptOneGeneralRecipient", func(m map[string]any) {
			m["recipients"] = []any{map[string]any{"encrypted_key": m["encrypted_key"]}}
			delete(m, "encrypted_key")
		}, ""},
		{"ShouldRejectProtectedEnc", func(m map[string]any) { m["protected"] = encode(`{"alg":"HPKE-0","enc":"A128GCM"}`) }, `"enc" header`},
		{"ShouldRejectEmptyEnc", func(m map[string]any) { m["protected"] = encode(`{"alg":"HPKE-0","enc":""}`) }, `"enc" header`},
		{"ShouldRejectNullEnc", func(m map[string]any) { m["protected"] = encode(`{"alg":"HPKE-0","enc":null}`) }, `"enc" header`},
		{"ShouldRejectUnprotectedEnc", func(m map[string]any) { m["unprotected"] = map[string]any{"enc": "A128GCM"} }, `"enc" header`},
		{"ShouldRejectRecipientEnc", func(m map[string]any) { m["header"] = map[string]any{"enc": "A128GCM"} }, `"enc" header`},
		{"ShouldRejectEK", func(m map[string]any) { m["header"] = map[string]any{"ek": "AAAA"} }, `"ek" header`},
		{"ShouldRejectUnprotectedAlg", func(m map[string]any) {
			m["protected"] = encode(`{"kid":"kid"}`)
			m["unprotected"] = map[string]any{"alg": "HPKE-0"}
		}, `protected "alg"`},
		{"ShouldRejectRecipientAlgWithoutProtected", func(m map[string]any) {
			delete(m, "protected")
			m["header"] = map[string]any{"alg": "HPKE-0"}
		}, `protected "alg"`},
		{"ShouldRejectIV", func(m map[string]any) { m["iv"] = "AAAAAAAAAAAAAAAA" }, "Initialization Vector"},
		{"ShouldRejectTag", func(m map[string]any) { m["tag"] = "AAAAAAAAAAAAAAAAAAAAAA" }, "Authentication Tag"},
		{"ShouldRejectMissingEncryptedKey", func(m map[string]any) { delete(m, "encrypted_key") }, "Encrypted Key"},
		{"ShouldRejectTwoRecipients", func(m map[string]any) {
			m["recipients"] = []any{map[string]any{"encrypted_key": m["encrypted_key"]}, map[string]any{"encrypted_key": m["encrypted_key"]}}
			delete(m, "encrypted_key")
		}, "exactly one recipient"},
		{"ShouldRejectSecondRecipientBesideKeyWrapping", func(m map[string]any) {
			m["protected"] = encode(`{"enc":"A128GCM"}`)
			m["recipients"] = []any{
				map[string]any{"header": map[string]any{"alg": "A128KW"}, "encrypted_key": "AAAA"},
				map[string]any{"header": map[string]any{"alg": "HPKE-0"}, "encrypted_key": m["encrypted_key"]},
			}
			delete(m, "encrypted_key")
		}, "exactly one recipient"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var msg map[string]any
			require.NoError(t, json.Unmarshal([]byte(token), &msg))
			tc.modify(msg)
			data, err := json.Marshal(msg)
			require.NoError(t, err)

			parsed, err := ParseEncryptedJSON(string(data), []KeyAlgorithm{HPKE_0, A128KW}, []ContentEncryption{A128GCM})
			if tc.err != "" {
				assert.ErrorContains(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			out, err := parsed.Decrypt(jwk)
			require.NoError(t, err)
			assert.Equal(t, "plaintext", string(out))
		})
	}
}

func TestHPKEIntegratedAllowlists(t *testing.T) {
	token, err := newHPKEIntegratedTestToken(t, newHPKEIntegratedTestKey(t, HPKE_0), nil).CompactSerialize()
	require.NoError(t, err)

	_, err = ParseEncryptedCompact(token, []KeyAlgorithm{HPKE_7}, nil)
	assert.ErrorContains(t, err, "unexpected key algorithm")
	_, err = ParseEncryptedCompact(token, []KeyAlgorithm{HPKE_0_KE, A128KW}, []ContentEncryption{A128GCM})
	assert.ErrorContains(t, err, "unexpected key algorithm")
	_, err = ParseEncryptedCompact(token, nil, nil)
	assert.ErrorContains(t, err, "no key algorithms")

	// The list can only be left out when none of the algorithms has a use for it.
	for _, algs := range [][]KeyAlgorithm{{HPKE_0, A128KW}, {HPKE_0, HPKE_0_KE}, {A128KW}, {"HPKE-5"}} {
		_, err = ParseEncryptedCompact(token, algs, nil)
		assert.ErrorContains(t, err, "no content encryption algorithms", "%v", algs)
	}

	// Every other algorithm still needs an "enc" header.
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"A128KW"}`))
	_, err = ParseEncryptedCompact(header+".AAAA.AAAA.AAAA.AAAA", []KeyAlgorithm{A128KW, HPKE_0}, []ContentEncryption{A128GCM})
	assert.ErrorContains(t, err, `missing header "enc"`)
}

func TestHPKEIntegratedDecryptRejects(t *testing.T) {
	jwk := newHPKEIntegratedTestKey(t, HPKE_0)
	raw := jwk.Key.(*ecdsa.PrivateKey)

	reparse := func(t *testing.T, protected string, modify func(parts []string)) *JSONWebEncryption {
		t.Helper()

		token, err := newHPKEIntegratedTestToken(t, jwk, nil).CompactSerialize()
		require.NoError(t, err)

		parts := strings.Split(token, ".")
		if protected != "" {
			parts[0] = base64.RawURLEncoding.EncodeToString([]byte(protected))
		}

		if modify != nil {
			modify(parts)
		}

		obj, err := ParseEncryptedCompact(strings.Join(parts, "."), hpkeIntegratedAlgs, nil)
		require.NoError(t, err)

		return obj
	}

	for name, obj := range map[string]*JSONWebEncryption{
		"ShouldRejectChangedHeader":     reparse(t, `{"alg":"HPKE-0","kid":"other"}`, nil),
		"ShouldRejectOtherSuite":        reparse(t, `{"alg":"HPKE-7","kid":"kid"}`, nil),
		"ShouldRejectOtherKEM":          reparse(t, `{"alg":"HPKE-1","kid":"kid"}`, nil),
		"ShouldRejectShortEncapsulated": reparse(t, "", func(parts []string) { parts[1] = "AAAA" }),
		"ShouldRejectChangedCiphertext": reparse(t, "", func(parts []string) { parts[3] = "AAAA" + parts[3] }),
		"ShouldRejectEmptyCiphertext":   reparse(t, "", func(parts []string) { parts[3] = "" }),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := obj.Decrypt(raw)
			assert.ErrorIs(t, err, ErrCryptoFailure)

			index, _, _, err := obj.DecryptMulti(raw)
			assert.ErrorIs(t, err, ErrCryptoFailure)
			assert.Equal(t, -1, index)
		})
	}

	_, err := reparse(t, `{"alg":"HPKE-0","psk_id":"AAAA"}`, nil).Decrypt(raw)
	assert.ErrorContains(t, err, "pre-shared key")
	_, err = reparse(t, `{"alg":"HPKE-0","crit":["exp"],"exp":1}`, nil).Decrypt(raw)
	assert.Error(t, err)

	obj := reparse(t, "", nil)

	for _, key := range []any{&raw.PublicKey, rsaTestKey, []byte("secret"), nil, (*ecdsa.PrivateKey)(nil), &ecdsa.PrivateKey{}, (*ecdh.PrivateKey)(nil), (*JSONWebKey)(nil)} {
		_, err = obj.Decrypt(key)
		assert.Error(t, err, "%T", key)
		assert.NotErrorIs(t, err, ErrCryptoFailure, "%T", key)
	}

	_, err = obj.Decrypt(JSONWebKey{Key: raw, Algorithm: string(HPKE_0_KE)})
	assert.ErrorIs(t, err, ErrUnsuitableKey)

	// The additional authenticated data is covered as well.
	withAAD := newHPKEIntegratedTestToken(t, jwk, []byte("aad"))
	withAAD.aad = []byte("other")
	_, err = withAAD.Decrypt(raw)
	assert.ErrorIs(t, err, ErrCryptoFailure)
}
