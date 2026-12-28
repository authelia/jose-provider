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
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose/internal/json"
)

var hpkeAlgs = []KeyAlgorithm{HPKE_8_KE, HPKE_9_KE, HPKE_10_KE, HPKE_12_KE, HPKE_13_KE}

// hpkeECAlgs are the algorithms which use EC keys, and the curve of each.
var hpkeECAlgs = []struct {
	alg   KeyAlgorithm
	curve elliptic.Curve
}{
	{HPKE_0_KE, elliptic.P256()},
	{HPKE_1_KE, elliptic.P384()},
	{HPKE_2_KE, elliptic.P521()},
	{HPKE_7_KE, elliptic.P256()},
}

var hpkeContentAlgs = []ContentEncryption{A128CBC_HS256, A192CBC_HS384, A256CBC_HS512, A128GCM, A192GCM, A256GCM}

func newHPKETestKey(t *testing.T, alg KeyAlgorithm) hpke.PrivateKey {
	t.Helper()

	suite, ok := getHPKESuite(alg)
	require.True(t, ok)

	key, err := suite.kem.GenerateKey()
	require.NoError(t, err)

	return key
}

// hpkeVector is a test vector of draft-ietf-jose-hpke-encrypt-22 Appendix A, unfolded, or of
// draft-ietf-jose-hpke-pq-pqt-02 Appendix A, from the unfolded set it refers to:
// https://github.com/panva/draft-jose-hpke-pq-pqt/blob/main/examples/jose-vectors.json
type hpkeVector struct {
	Alg       KeyAlgorithm    `json:"alg"`
	JWK       json.RawMessage `json:"jwk"`
	Flattened json.RawMessage `json:"flattened"`
	Compact   string          `json:"compact"`
}

func TestHPKEVectors(t *testing.T) {
	var vectors []hpkeVector //nolint:prealloc // The number of vectors is only known once they are read.

	for _, name := range []string{
		"test/fixtures/draft-ietf-jose-hpke-encrypt-22/key-encryption.json",
		"test/fixtures/draft-ietf-jose-hpke-pq-pqt-02/key-encryption.json",
	} {
		data, err := os.ReadFile(name)
		require.NoError(t, err)

		var set []hpkeVector
		require.NoError(t, json.Unmarshal(data, &set))

		vectors = append(vectors, set...)
	}

	algs := make([]KeyAlgorithm, 0, len(hpkeECAlgs)+len(hpkeAlgs)+1)
	for _, tc := range hpkeECAlgs {
		if tc.alg == HPKE_7_KE {
			algs = append(algs, HPKE_3_KE)
		}

		algs = append(algs, tc.alg)
	}

	algs = append(algs, hpkeAlgs...)

	require.Len(t, vectors, len(algs))

	const plaintext = "You can trust us to stick with you through thick and thin"

	for i, vector := range vectors {
		t.Run(string(vector.Alg), func(t *testing.T) {
			require.Equal(t, algs[i], vector.Alg)

			var key JSONWebKey
			require.NoError(t, json.Unmarshal(vector.JWK, &key))
			assert.True(t, key.Valid())
			assert.False(t, key.IsPublic())

			out, err := json.Marshal(key)
			require.NoError(t, err)
			assert.JSONEq(t, string(vector.JWK), string(out))

			// The draft uses the JWK Thumbprint of each key as its "kid".
			thumbprint, err := key.Thumbprint(crypto.SHA256)
			require.NoError(t, err)
			assert.Equal(t, key.KeyID, base64.RawURLEncoding.EncodeToString(thumbprint))

			compact, err := ParseEncryptedCompact(vector.Compact, []KeyAlgorithm{vector.Alg}, hpkeContentAlgs)
			require.NoError(t, err)
			decrypted, err := compact.Decrypt(key)
			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(string(decrypted), plaintext), "%q", decrypted)

			flattened, err := ParseEncryptedJSON(string(vector.Flattened), []KeyAlgorithm{vector.Alg}, hpkeContentAlgs)
			require.NoError(t, err)
			decrypted, err = flattened.Decrypt(&JSONWebKeySet{Keys: []JSONWebKey{key}})
			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(string(decrypted), plaintext), "%q", decrypted)
			assert.Equal(t, "The Fellowship of the Ring", string(flattened.GetAuthData()))
		})
	}
}

func TestHPKERoundtrip(t *testing.T) {
	for _, alg := range hpkeAlgs {
		key := newHPKETestKey(t, alg)

		for _, enc := range hpkeContentAlgs {
			t.Run(fmt.Sprintf("%s/%s", alg, enc), func(t *testing.T) {
				encrypter, err := NewEncrypter(enc, Recipient{Algorithm: alg, Key: key.PublicKey(), KeyID: "k"}, &EncrypterOptions{Compression: DEFLATE})
				require.NoError(t, err)

				obj, err := encrypter.EncryptWithAuthData([]byte("plaintext"), []byte("aad"))
				require.NoError(t, err)

				parsed, err := ParseEncryptedJSON(obj.FullSerialize(), []KeyAlgorithm{alg}, []ContentEncryption{enc})
				require.NoError(t, err)
				out, err := parsed.Decrypt(key)
				require.NoError(t, err)
				assert.Equal(t, "plaintext", string(out))

				obj, err = encrypter.Encrypt([]byte("plaintext"))
				require.NoError(t, err)
				compact, err := obj.CompactSerialize()
				require.NoError(t, err)

				parsed, err = ParseEncryptedCompact(compact, []KeyAlgorithm{alg}, []ContentEncryption{enc})
				require.NoError(t, err)
				out, err = parsed.Decrypt(JSONWebKey{Key: key, Algorithm: string(alg)})
				require.NoError(t, err)
				assert.Equal(t, "plaintext", string(out))

				_, err = parsed.Decrypt(newHPKETestKey(t, alg))
				assert.ErrorIs(t, err, ErrCryptoFailure)
			})
		}
	}
}

func TestHPKERecipientInfo(t *testing.T) {
	// The example of draft-ietf-jose-hpke-encrypt-22 Section 6.1.1.
	assert.Equal(t, "4a4f53452d48504b452072637074ff4131323847434dff", fmt.Sprintf("%x", hpkeRecipientInfo(A128GCM)))
}

func TestHPKEMultiRecipient(t *testing.T) {
	hybrid, pure := newHPKETestKey(t, HPKE_9_KE), newHPKETestKey(t, HPKE_13_KE)
	symmetric := make([]byte, 32)

	encrypter, err := NewMultiEncrypter(A256GCM, []Recipient{
		{Algorithm: A256KW, Key: symmetric, KeyID: "a"},
		{Algorithm: HPKE_9_KE, Key: hybrid.PublicKey(), KeyID: "b"},
		{Algorithm: HPKE_13_KE, Key: pure.PublicKey(), KeyID: "c"},
	}, nil)
	require.NoError(t, err)

	obj, err := encrypter.Encrypt([]byte("plaintext"))
	require.NoError(t, err)

	parsed, err := ParseEncryptedJSON(obj.FullSerialize(), []KeyAlgorithm{A256KW, HPKE_9_KE, HPKE_13_KE}, []ContentEncryption{A256GCM})
	require.NoError(t, err)

	for want, key := range []any{symmetric, hybrid, pure} {
		index, _, out, err := parsed.DecryptMulti(key)
		require.NoError(t, err)
		assert.Equal(t, want, index)
		assert.Equal(t, "plaintext", string(out))
	}
}

func TestHPKEMultiRecipientRequiresQuantumResistance(t *testing.T) {
	pq := Recipient{Algorithm: HPKE_12_KE, Key: newHPKETestKey(t, HPKE_12_KE).PublicKey()}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	for _, traditional := range []Recipient{
		{Algorithm: RSA_OAEP_256, Key: &rsaTestKey.PublicKey},
		{Algorithm: ECDH_ES_A256KW, Key: &ecKey.PublicKey},
	} {
		for _, recipients := range [][]Recipient{{pq, traditional}, {traditional, pq}} {
			_, err := NewMultiEncrypter(A256GCM, recipients, nil)
			assert.ErrorContains(t, err, "not quantum-resistant")
		}

		_, err := NewMultiEncrypter(A256GCM, []Recipient{traditional, traditional}, nil)
		assert.NoError(t, err)
	}
}

func TestHPKEEncrypterRejects(t *testing.T) {
	key := newHPKETestKey(t, HPKE_12_KE)

	// Another algorithm's KEM, the Integrated Encryption algorithm of the same KEM, and a private key.
	for _, recipient := range []Recipient{
		{Algorithm: HPKE_13_KE, Key: key.PublicKey()},
		{Algorithm: HPKE_8_KE, Key: key.PublicKey()},
		{Algorithm: "HPKE-12", Key: key.PublicKey()},
		{Algorithm: RSA_OAEP_256, Key: key.PublicKey()},
		{Algorithm: HPKE_12_KE, Key: &rsaTestKey.PublicKey},
		{Algorithm: HPKE_12_KE, Key: []byte("secret")},
		{Algorithm: HPKE_12_KE, Key: key},
	} {
		encrypter, err := NewEncrypter(A256GCM, recipient, nil)
		if err == nil {
			_, err = encrypter.Encrypt([]byte("plaintext"))
		}

		assert.Error(t, err, "%s with %T", recipient.Algorithm, recipient.Key)
	}

	for _, name := range []HeaderKey{"ek", "psk_id"} {
		_, err := NewEncrypter(A256GCM, Recipient{Algorithm: HPKE_12_KE, Key: key.PublicKey()}, (&EncrypterOptions{}).WithHeader(name, "AAAA"))
		assert.ErrorIs(t, err, ErrReservedHeaderParameter, "%s", name)

		// The options share their headers with the encrypter, so one may also be added later.
		opts := (&EncrypterOptions{}).WithType("JWE")
		encrypter, err := NewEncrypter(A256GCM, Recipient{Algorithm: HPKE_12_KE, Key: key.PublicKey()}, opts)
		require.NoError(t, err)
		opts.WithHeader(name, "AAAA")

		_, err = encrypter.Encrypt([]byte("plaintext"))
		assert.ErrorIs(t, err, ErrReservedHeaderParameter, "%s", name)
	}
}

func TestHPKEDecryptRejectsHeaders(t *testing.T) {
	key := newHPKETestKey(t, HPKE_12_KE)
	encrypter, err := NewEncrypter(A256GCM, Recipient{Algorithm: HPKE_12_KE, Key: key.PublicKey()}, nil)
	require.NoError(t, err)
	obj, err := encrypter.Encrypt([]byte("plaintext"))
	require.NoError(t, err)

	decrypter := &hpkeKeyDecrypter{privateKey: key}

	testCases := []struct {
		name   string
		modify func(header rawHeader) error
		err    string
	}{
		{"Unmodified", func(rawHeader) error { return nil }, ""},
		{"MissingEK", func(h rawHeader) error { delete(h, headerEK); return nil }, "missing ek"},
		{"NonStringEK", func(h rawHeader) error { return h.set(headerEK, 1) }, "invalid ek"},
		{"ShortEK", func(h rawHeader) error { return h.set(headerEK, "AAAA") }, "cryptographic primitive"},
		{"PSK", func(h rawHeader) error { return h.set(headerPSKID, "AAAA") }, "pre-shared key"},
		{"NullPSK", func(h rawHeader) error { h[headerPSKID] = nil; return nil }, "pre-shared key"},
		{"OtherAlgorithm", func(h rawHeader) error { return h.set(headerAlgorithm, HPKE_13_KE) }, "unsupported algorithm"},
		{"IntegratedAlgorithm", func(h rawHeader) error { return h.set(headerAlgorithm, "HPKE-12") }, "unsupported algorithm"},
		// A128CBC-HS256 has a key of the same size, so only the Recipient_structure tells the two apart.
		{"OtherEncryption", func(h rawHeader) error { return h.set(headerEncryption, A128CBC_HS256) }, "cryptographic primitive"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			header := obj.mergedHeaders(&obj.recipients[0])
			require.NoError(t, tc.modify(header))

			_, err := decrypter.decryptKey(header, &obj.recipients[0], nil)
			if tc.err == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tc.err)
			}
		})
	}
}

func TestHPKEJWK(t *testing.T) {
	for _, alg := range hpkeAlgs {
		t.Run(string(alg), func(t *testing.T) {
			private := JSONWebKey{Key: newHPKETestKey(t, alg), Algorithm: string(alg), Use: "enc", KeyOps: []string{"unwrapKey"}}
			public := private.Public()
			assert.True(t, public.IsPublic())
			assert.True(t, public.Valid())
			assert.Equal(t, []string{"wrapKey"}, public.KeyOps)

			data, err := json.Marshal(public)
			require.NoError(t, err)
			assert.NotContains(t, string(data), `"priv"`)

			var parsed JSONWebKey
			require.NoError(t, json.Unmarshal(data, &parsed))
			assert.True(t, parsed.IsPublic())

			// The two halves share a thumbprint.
			want, err := private.Thumbprint(crypto.SHA256)
			require.NoError(t, err)
			got, err := parsed.Thumbprint(crypto.SHA256)
			require.NoError(t, err)
			assert.Equal(t, want, got)

			encrypter, err := NewEncrypter(A256GCM, Recipient{Algorithm: alg, Key: parsed}, nil)
			require.NoError(t, err)
			obj, err := encrypter.Encrypt([]byte("plaintext"))
			require.NoError(t, err)
			out, err := obj.Decrypt(private)
			require.NoError(t, err)
			assert.Equal(t, "plaintext", string(out))
		})
	}
}

func TestHPKEJWKRequiresMatchingAlgorithm(t *testing.T) {
	key := newHPKETestKey(t, HPKE_12_KE)
	x25519, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	traditional, err := hpke.NewDHKEMPrivateKey(x25519)
	require.NoError(t, err)

	for _, jwk := range []JSONWebKey{
		{Key: key},
		{Key: key.PublicKey()},
		{Key: key, Algorithm: "HPKE-12"},
		{Key: key, Algorithm: string(HPKE_13_KE)},
		{Key: traditional, Algorithm: string(HPKE_9_KE)},
		{Key: traditional, Algorithm: "HPKE-3-KE"},
	} {
		assert.False(t, jwk.Valid(), "%T %q", jwk.Key, jwk.Algorithm)
		_, err := json.Marshal(jwk)
		assert.Error(t, err)
		_, err = jwk.Thumbprint(crypto.SHA256)
		assert.Error(t, err)
	}
}

func TestHPKEJWKParseRejects(t *testing.T) {
	encode := func(key hpke.PrivateKey) (pub, priv string) {
		data, err := key.Bytes()
		require.NoError(t, err)

		return base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), base64.RawURLEncoding.EncodeToString(data)
	}

	pub, priv := encode(newHPKETestKey(t, HPKE_12_KE))
	otherPub, _ := encode(newHPKETestKey(t, HPKE_12_KE))

	for name, data := range map[string]string{
		"MissingPub":  fmt.Sprintf(`{"kty":"AKP","alg":"HPKE-12-KE","priv":%q}`, priv),
		"EmptyPub":    `{"kty":"AKP","alg":"HPKE-12-KE","pub":""}`,
		"EmptyPriv":   fmt.Sprintf(`{"kty":"AKP","alg":"HPKE-12-KE","pub":%q,"priv":""}`, pub),
		"ShortPriv":   fmt.Sprintf(`{"kty":"AKP","alg":"HPKE-12-KE","pub":%q,"priv":%q}`, pub, priv[:43]),
		"MismatchPub": fmt.Sprintf(`{"kty":"AKP","alg":"HPKE-12-KE","pub":%q,"priv":%q}`, otherPub, priv),
		"OtherKEM":    fmt.Sprintf(`{"kty":"AKP","alg":"HPKE-13-KE","pub":%q}`, pub),
		"Integrated":  fmt.Sprintf(`{"kty":"AKP","alg":"HPKE-12","pub":%q}`, pub),
		"MissingAlg":  fmt.Sprintf(`{"kty":"AKP","pub":%q}`, pub),
		"Certificate": fmt.Sprintf(`{"kty":"AKP","alg":"HPKE-12-KE","pub":%q,"x5c":[%q]}`, pub, base64.StdEncoding.EncodeToString(testCertificates[0].Raw)),
	} {
		t.Run(name, func(t *testing.T) {
			var key JSONWebKey
			assert.Error(t, json.Unmarshal([]byte(data), &key))
		})
	}

	// A key which lacks a required member is malformed rather than unsupported.
	err := new(JSONWebKey).UnmarshalJSON([]byte(`{"kty":"AKP","alg":"HPKE-12-KE"}`))
	assert.ErrorContains(t, err, "missing pub value")
	assert.NotErrorIs(t, err, ErrUnsupportedKeyType)

	// An embedded key, which comes from the sender, must not carry the private half.
	var key JSONWebKey

	data := fmt.Sprintf(`{"kty":"AKP","alg":"HPKE-12-KE","pub":%q,"priv":%q}`, pub, priv)
	assert.ErrorContains(t, key.unmarshalJSON([]byte(data), false, Limits{}), "private parameters")
	assert.NoError(t, key.unmarshalJSON([]byte(data), true, Limits{}))
}

func newHPKETestECKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)

	return key
}

func TestHPKEECRoundtrip(t *testing.T) {
	for _, tc := range hpkeECAlgs {
		key := newHPKETestECKey(t, tc.curve)

		for _, enc := range hpkeContentAlgs {
			t.Run(fmt.Sprintf("%s/%s", tc.alg, enc), func(t *testing.T) {
				recipient := Recipient{Algorithm: tc.alg, Key: JSONWebKey{Key: &key.PublicKey, Algorithm: string(tc.alg), KeyID: "k", Use: "enc"}}
				encrypter, err := NewEncrypter(enc, recipient, &EncrypterOptions{Compression: DEFLATE})
				require.NoError(t, err)

				obj, err := encrypter.EncryptWithAuthData([]byte("plaintext"), []byte("aad"))
				require.NoError(t, err)

				parsed, err := ParseEncryptedJSON(obj.FullSerialize(), []KeyAlgorithm{tc.alg}, []ContentEncryption{enc})
				require.NoError(t, err)
				assert.Equal(t, "k", parsed.Header.KeyID)
				out, err := parsed.Decrypt(key)
				require.NoError(t, err)
				assert.Equal(t, "plaintext", string(out))

				obj, err = encrypter.Encrypt([]byte("plaintext"))
				require.NoError(t, err)
				compact, err := obj.CompactSerialize()
				require.NoError(t, err)

				parsed, err = ParseEncryptedCompact(compact, []KeyAlgorithm{tc.alg}, []ContentEncryption{enc})
				require.NoError(t, err)
				out, err = parsed.Decrypt(JSONWebKey{Key: key, Algorithm: string(tc.alg)})
				require.NoError(t, err)
				assert.Equal(t, "plaintext", string(out))

				_, err = parsed.Decrypt(newHPKETestECKey(t, tc.curve))
				assert.ErrorIs(t, err, ErrCryptoFailure)

				// A JWK for another algorithm must not decrypt it, although the key is the same.
				_, err = parsed.Decrypt(JSONWebKey{Key: key, Algorithm: string(ECDH_ES)})
				assert.Error(t, err)
			})
		}
	}
}

func TestHPKEECMultiRecipient(t *testing.T) {
	p256, p384 := newHPKETestECKey(t, elliptic.P256()), newHPKETestECKey(t, elliptic.P384())

	// These algorithms are not quantum-resistant, so they can be combined with the others which are not.
	recipients := []Recipient{
		{Algorithm: RSA_OAEP_256, Key: &rsaTestKey.PublicKey, KeyID: "a"},
		{Algorithm: HPKE_7_KE, Key: &p256.PublicKey, KeyID: "b"},
		{Algorithm: HPKE_1_KE, Key: &p384.PublicKey, KeyID: "c"},
	}

	encrypter, err := NewMultiEncrypter(A256GCM, recipients, nil)
	require.NoError(t, err)

	obj, err := encrypter.Encrypt([]byte("plaintext"))
	require.NoError(t, err)

	parsed, err := ParseEncryptedJSON(obj.FullSerialize(), []KeyAlgorithm{RSA_OAEP_256, HPKE_7_KE, HPKE_1_KE}, []ContentEncryption{A256GCM})
	require.NoError(t, err)

	for want, key := range []any{rsaTestKey, p256, p384} {
		index, _, out, err := parsed.DecryptMulti(key)
		require.NoError(t, err)
		assert.Equal(t, want, index)
		assert.Equal(t, "plaintext", string(out))
	}

	// They cannot be combined with a post-quantum one.
	_, err = NewMultiEncrypter(A256GCM, append(recipients[1:2:2], Recipient{Algorithm: HPKE_12_KE, Key: newHPKETestKey(t, HPKE_12_KE).PublicKey()}), nil)
	assert.ErrorContains(t, err, "not quantum-resistant")
}

func TestHPKEECEncrypterRejects(t *testing.T) {
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	require.NoError(t, err)

	key := newHPKETestECKey(t, elliptic.P256())

	for name, recipient := range map[string]Recipient{
		"OtherCurve":           {Algorithm: HPKE_1_KE, Key: &key.PublicKey},
		"UnsupportedCurve":     {Algorithm: HPKE_0_KE, Key: &p224.PublicKey},
		"PostQuantumAlgorithm": {Algorithm: HPKE_8_KE, Key: &key.PublicKey},
		"IntegratedAlgorithm":  {Algorithm: "HPKE-0", Key: &key.PublicKey},
		"PrivateKey":           {Algorithm: HPKE_0_KE, Key: key},
		"NilKey":               {Algorithm: HPKE_0_KE, Key: (*ecdsa.PublicKey)(nil)},
		"EmptyKey":             {Algorithm: HPKE_0_KE, Key: &ecdsa.PublicKey{}},
		"NotOnCurve":           {Algorithm: HPKE_0_KE, Key: &ecdsa.PublicKey{Curve: elliptic.P256(), X: key.X, Y: key.X}},
		"RSAKey":               {Algorithm: HPKE_0_KE, Key: &rsaTestKey.PublicKey},
		"PostQuantumKey":       {Algorithm: HPKE_0_KE, Key: newHPKETestKey(t, HPKE_8_KE).PublicKey()},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewEncrypter(A256GCM, recipient, nil)
			assert.Error(t, err)
		})
	}

	for _, name := range []HeaderKey{"ek", "psk_id"} {
		_, err := NewEncrypter(A256GCM, Recipient{Algorithm: HPKE_0_KE, Key: &key.PublicKey}, (&EncrypterOptions{}).WithHeader(name, "AAAA"))
		assert.ErrorIs(t, err, ErrReservedHeaderParameter, "%s", name)
	}
}

func TestHPKEECDecryptRejects(t *testing.T) {
	key := newHPKETestECKey(t, elliptic.P256())
	encrypter, err := NewEncrypter(A256GCM, Recipient{Algorithm: HPKE_0_KE, Key: &key.PublicKey}, nil)
	require.NoError(t, err)
	obj, err := encrypter.Encrypt([]byte("plaintext"))
	require.NoError(t, err)

	testCases := []struct {
		name   string
		key    *ecdsa.PrivateKey
		modify func(header rawHeader) error
		err    string
	}{
		{"Unmodified", key, func(rawHeader) error { return nil }, ""},
		{"MissingEK", key, func(h rawHeader) error { delete(h, headerEK); return nil }, "missing ek"},
		{"ShortEK", key, func(h rawHeader) error { return h.set(headerEK, "AAAA") }, "cryptographic primitive"},
		{"PSK", key, func(h rawHeader) error { return h.set(headerPSKID, "AAAA") }, "pre-shared key"},
		// HPKE-7-KE has the same KEM, so only the cipher suite tells the two apart.
		{"OtherSuite", key, func(h rawHeader) error { return h.set(headerAlgorithm, HPKE_7_KE) }, "cryptographic primitive"},
		{"OtherCurveAlgorithm", key, func(h rawHeader) error { return h.set(headerAlgorithm, HPKE_1_KE) }, "unsupported algorithm"},
		{"PostQuantumAlgorithm", key, func(h rawHeader) error { return h.set(headerAlgorithm, HPKE_8_KE) }, "unsupported algorithm"},
		{"OtherEncryption", key, func(h rawHeader) error { return h.set(headerEncryption, A128CBC_HS256) }, "cryptographic primitive"},
		{"OtherCurveKey", newHPKETestECKey(t, elliptic.P384()), func(rawHeader) error { return nil }, "unsupported algorithm"},
		{"EmptyKey", &ecdsa.PrivateKey{}, func(rawHeader) error { return nil }, "invalid EC private key"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			header := obj.mergedHeaders(&obj.recipients[0])
			require.NoError(t, tc.modify(header))

			_, err := ecDecrypterSigner{privateKey: tc.key}.decryptKey(header, &obj.recipients[0], nil)
			if tc.err == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tc.err)
			}
		})
	}
}

// The keys of these algorithms are EC or OKP keys, so they must not have an AKP representation.
func TestHPKETraditionalIsNotAKP(t *testing.T) {
	for _, alg := range []KeyAlgorithm{HPKE_0_KE, HPKE_1_KE, HPKE_2_KE, HPKE_3_KE, HPKE_7_KE} {
		t.Run(string(alg), func(t *testing.T) {
			key := newHPKETestKey(t, alg)
			jwk := JSONWebKey{Key: key, Algorithm: string(alg)}

			assert.False(t, jwk.Valid())
			_, err := json.Marshal(jwk)
			assert.ErrorIs(t, err, ErrUnsupportedKeyType)
			_, err = jwk.Thumbprint(crypto.SHA256)
			assert.ErrorIs(t, err, ErrUnsupportedKeyType)

			data := fmt.Sprintf(`{"kty":"AKP","alg":%q,"pub":%q}`, alg, base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()))
			assert.Error(t, json.Unmarshal([]byte(data), &jwk))
		})
	}
}

func TestHPKEX25519Roundtrip(t *testing.T) {
	private := newX25519TestKey(t)
	jwk := JSONWebKey{Key: private, KeyID: "kid", Algorithm: string(HPKE_3_KE), Use: "enc"}

	for _, enc := range hpkeContentAlgs {
		t.Run(string(enc), func(t *testing.T) {
			encrypter, err := NewEncrypter(enc, Recipient{Algorithm: HPKE_3_KE, Key: jwk.Public()}, nil)
			require.NoError(t, err)

			obj, err := encrypter.Encrypt([]byte("plaintext"))
			require.NoError(t, err)
			compact, err := obj.CompactSerialize()
			require.NoError(t, err)

			parsed, err := ParseEncryptedCompact(compact, []KeyAlgorithm{HPKE_3_KE}, []ContentEncryption{enc})
			require.NoError(t, err)
			assert.Equal(t, "kid", parsed.Header.KeyID)

			for _, key := range []any{private, jwk, &JSONWebKeySet{Keys: []JSONWebKey{jwk}}} {
				out, err := parsed.Decrypt(key)
				require.NoError(t, err, "%T", key)
				assert.Equal(t, "plaintext", string(out))
			}

			_, err = parsed.Decrypt(newX25519TestKey(t))
			assert.ErrorIs(t, err, ErrCryptoFailure)
			_, err = parsed.Decrypt(newHPKETestECKey(t, elliptic.P256()))
			assert.Error(t, err)
			_, err = parsed.Decrypt(JSONWebKey{Key: private, Algorithm: string(ECDH_ES)})
			assert.Error(t, err)
		})
	}
}

func TestHPKEX25519MultiRecipient(t *testing.T) {
	x25519, ec := newX25519TestKey(t), newHPKETestECKey(t, elliptic.P256())

	recipients := []Recipient{
		{Algorithm: HPKE_3_KE, Key: x25519.PublicKey()},
		{Algorithm: ECDH_ES_A128KW, Key: &ec.PublicKey},
	}

	encrypter, err := NewMultiEncrypter(A256GCM, recipients, nil)
	require.NoError(t, err)
	obj, err := encrypter.Encrypt([]byte("plaintext"))
	require.NoError(t, err)

	for want, key := range []any{x25519, ec} {
		index, _, out, err := obj.DecryptMulti(key)
		require.NoError(t, err)
		assert.Equal(t, want, index)
		assert.Equal(t, "plaintext", string(out))
	}

	recipients[1] = Recipient{Algorithm: HPKE_9_KE, Key: newHPKETestKey(t, HPKE_9_KE).PublicKey()}
	_, err = NewMultiEncrypter(A256GCM, recipients, nil)
	assert.ErrorContains(t, err, "not quantum-resistant")
}

func TestHPKEX25519Rejects(t *testing.T) {
	private := newX25519TestKey(t)

	p256, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	low, err := ecdh.X25519().NewPublicKey(make([]byte, 32))
	require.NoError(t, err)

	for name, recipient := range map[string]Recipient{
		"ShouldRejectNil":                 {Algorithm: HPKE_3_KE, Key: (*ecdh.PublicKey)(nil)},
		"ShouldRejectZeroValue":           {Algorithm: HPKE_3_KE, Key: &ecdh.PublicKey{}},
		"ShouldRejectNISTCurve":           {Algorithm: HPKE_0_KE, Key: p256.PublicKey()},
		"ShouldRejectPrivateKey":          {Algorithm: HPKE_3_KE, Key: private},
		"ShouldRejectEd25519":             {Algorithm: HPKE_3_KE, Key: ed25519PublicKey},
		"ShouldRejectECKey":               {Algorithm: HPKE_3_KE, Key: &ecTestKey256.PublicKey},
		"ShouldRejectECAlgorithm":         {Algorithm: HPKE_0_KE, Key: private.PublicKey()},
		"ShouldRejectHybridAlgorithm":     {Algorithm: HPKE_9_KE, Key: private.PublicKey()},
		"ShouldRejectIntegratedAlgorithm": {Algorithm: "HPKE-3", Key: private.PublicKey()},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewEncrypter(A256GCM, recipient, nil)
			assert.Error(t, err)
		})
	}

	// A low-order point produces the all-zero shared secret.
	encrypter, err := NewEncrypter(A256GCM, Recipient{Algorithm: HPKE_3_KE, Key: low}, nil)
	require.NoError(t, err)
	_, err = encrypter.Encrypt([]byte("plaintext"))
	assert.Error(t, err)

	encrypter, err = NewEncrypter(A256GCM, Recipient{Algorithm: HPKE_3_KE, Key: private.PublicKey()}, nil)
	require.NoError(t, err)
	obj, err := encrypter.Encrypt([]byte("plaintext"))
	require.NoError(t, err)

	header := obj.mergedHeaders(&obj.recipients[0])
	require.NoError(t, header.set(headerEK, newBuffer(low.Bytes())))
	_, err = (&x25519KeyDecrypter{privateKey: private}).decryptKey(header, &obj.recipients[0], nil)
	assert.ErrorIs(t, err, ErrCryptoFailure)

	for _, key := range []*ecdh.PrivateKey{nil, {}, p256} {
		_, err = obj.Decrypt(key)
		assert.Error(t, err)
	}
}
