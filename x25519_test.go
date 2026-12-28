// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"crypto"
	"crypto/aes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	josecipher "authelia.com/provider/jose/cipher"
	"authelia.com/provider/jose/internal/json"
)

var x25519Algs = []KeyAlgorithm{ECDH_ES, ECDH_ES_A128KW, ECDH_ES_A192KW, ECDH_ES_A256KW}

var x25519Encs = []ContentEncryption{A128CBC_HS256, A192CBC_HS384, A256CBC_HS512, A128GCM, A192GCM, A256GCM}

const (
	// The key of RFC 8037 Appendix A.6, whose private half is Bob's key of RFC 7748 Section 6.1.
	x25519VectorPublicJWK = `{"kty":"OKP","crv":"X25519","kid":"Bob","x":"3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08"}`
	x25519VectorPrivate   = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
	x25519VectorEPKJWK    = `{"kty":"OKP","crv":"X25519","x":"hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo"}`
	x25519VectorEphemeral = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
	x25519VectorZ         = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
)

func newX25519TestKey(t *testing.T) *ecdh.PrivateKey {
	t.Helper()

	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)

	return key
}

func x25519FromHex(t *testing.T, value string) *ecdh.PrivateKey {
	t.Helper()

	data, err := hex.DecodeString(value)
	require.NoError(t, err)

	key, err := ecdh.X25519().NewPrivateKey(data)
	require.NoError(t, err)

	return key
}

// independentECDHES is the Concat KDF of RFC 7518 Section 4.6.2, for a key of at most 32 bytes.
func independentECDHES(z []byte, algID string, apu, apv []byte, size int) []byte {
	field := func(out, data []byte) []byte {
		return append(binary.BigEndian.AppendUint32(out, uint32(len(data))), data...)
	}

	input := append([]byte{0, 0, 0, 1}, z...)
	input = field(input, []byte(algID))
	input = field(input, apu)
	input = field(input, apv)
	input = binary.BigEndian.AppendUint32(input, uint32(size)*8)

	sum := sha256.Sum256(input)

	return sum[:size]
}

func TestX25519RFC8037Vector(t *testing.T) {
	var public, epk JSONWebKey

	require.NoError(t, json.Unmarshal([]byte(x25519VectorPublicJWK), &public))
	require.NoError(t, json.Unmarshal([]byte(x25519VectorEPKJWK), &epk))

	private, ephemeral := x25519FromHex(t, x25519VectorPrivate), x25519FromHex(t, x25519VectorEphemeral)

	assert.Equal(t, private.PublicKey(), public.Key)
	assert.Equal(t, ephemeral.PublicKey(), epk.Key)

	data, err := json.Marshal(JSONWebKey{Key: ephemeral.PublicKey()})
	require.NoError(t, err)
	assert.JSONEq(t, x25519VectorEPKJWK, string(data))

	z, err := hex.DecodeString(x25519VectorZ)
	require.NoError(t, err)

	expected := independentECDHES(z, "ECDH-ES+A128KW", nil, nil, 16)

	sender, err := josecipher.DeriveECDHESKey("ECDH-ES+A128KW", nil, nil, ephemeral, private.PublicKey(), 16)
	require.NoError(t, err)
	assert.Equal(t, expected, sender)

	receiver, err := josecipher.DeriveECDHESKey("ECDH-ES+A128KW", nil, nil, private, ephemeral.PublicKey(), 16)
	require.NoError(t, err)
	assert.Equal(t, expected, receiver)

	// The protected header of the appendix, in a message whose key is wrapped without the code under test.
	header := `{"alg":"ECDH-ES+A128KW","epk":` + x25519VectorEPKJWK + `,"enc":"A128GCM","kid":"Bob"}`
	protected := base64.RawURLEncoding.EncodeToString([]byte(header))
	cek := []byte("0123456789abcdef")

	block, err := aes.NewCipher(expected)
	require.NoError(t, err)
	wrapped, err := josecipher.KeyWrap(block, cek)
	require.NoError(t, err)

	parts, err := getContentCipher(A128GCM).encrypt(cek, []byte(protected), []byte("plaintext"))
	require.NoError(t, err)

	encode := base64.RawURLEncoding.EncodeToString
	token := protected + "." + encode(wrapped) + "." + encode(parts.iv) + "." + encode(parts.ciphertext) + "." + encode(parts.tag)

	obj, err := ParseEncryptedCompact(token, []KeyAlgorithm{ECDH_ES_A128KW}, []ContentEncryption{A128GCM})
	require.NoError(t, err)
	plaintext, err := obj.Decrypt(private)
	require.NoError(t, err)
	assert.Equal(t, "plaintext", string(plaintext))
}

func TestX25519Thumbprint(t *testing.T) {
	private := x25519FromHex(t, x25519VectorPrivate)

	// RFC 8037 Section 2: the members are "crv", "kty" and "x", in lexicographic order.
	expected := sha256.Sum256([]byte(`{"crv":"X25519","kty":"OKP","x":"3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08"}`))

	for _, key := range []any{private, private.PublicKey()} {
		thumbprint, err := (&JSONWebKey{Key: key}).Thumbprint(crypto.SHA256)
		require.NoError(t, err)
		assert.Equal(t, expected[:], thumbprint)
	}
}

func TestX25519JWK(t *testing.T) {
	private := newX25519TestKey(t)
	jwk := JSONWebKey{Key: private, KeyID: "kid", Algorithm: string(ECDH_ES), Use: "enc", KeyOps: []string{"deriveKey"}}

	assert.True(t, jwk.Valid())
	assert.False(t, jwk.IsPublic())

	public := jwk.Public()
	assert.True(t, public.Valid())
	assert.True(t, public.IsPublic())
	assert.Equal(t, private.PublicKey(), public.Key)
	assert.Equal(t, public, public.Public())

	for _, key := range []JSONWebKey{jwk, public} {
		data, err := json.Marshal(key)
		require.NoError(t, err)

		var members map[string]any
		require.NoError(t, json.Unmarshal(data, &members))
		assert.Equal(t, "OKP", members["kty"])
		assert.Equal(t, "X25519", members["crv"])

		_, hasPrivate := members["d"]
		assert.Equal(t, !key.IsPublic(), hasPrivate)

		var parsed JSONWebKey
		require.NoError(t, json.Unmarshal(data, &parsed))
		assert.Equal(t, key.Key, parsed.Key)
		assert.Equal(t, key.KeyID, parsed.KeyID)
		assert.Equal(t, key.Algorithm, parsed.Algorithm)
		assert.Equal(t, key.Use, parsed.Use)
		assert.Equal(t, key.KeyOps, parsed.KeyOps)

		err = parsed.unmarshalJSON(data, false, Limits{})
		if key.IsPublic() {
			assert.NoError(t, err)
		} else {
			assert.ErrorContains(t, err, "private parameters")
		}
	}
}

func TestX25519JWKParseRejects(t *testing.T) {
	encode := base64.RawURLEncoding.EncodeToString
	key := newX25519TestKey(t)
	x, d := encode(key.PublicKey().Bytes()), encode(key.Bytes())
	other := encode(newX25519TestKey(t).PublicKey().Bytes())
	long := encode(make([]byte, 33))

	testCases := []struct {
		name, data, err string
	}{
		{"ShouldRejectMissingX", `{"kty":"OKP","crv":"X25519"}`, "missing x"},
		{"ShouldRejectEmptyX", `{"kty":"OKP","crv":"X25519","x":""}`, "wrong length for x"},
		{"ShouldRejectShortX", `{"kty":"OKP","crv":"X25519","x":"AQIDBA"}`, "wrong length for x"},
		{"ShouldRejectLongX", fmt.Sprintf(`{"kty":"OKP","crv":"X25519","x":%q}`, long), "wrong length for x"},
		{"ShouldRejectPrivateMissingX", fmt.Sprintf(`{"kty":"OKP","crv":"X25519","d":%q}`, d), "missing x"},
		{"ShouldRejectEmptyD", fmt.Sprintf(`{"kty":"OKP","crv":"X25519","x":%q,"d":""}`, x), "wrong length for d"},
		{"ShouldRejectShortD", fmt.Sprintf(`{"kty":"OKP","crv":"X25519","x":%q,"d":"AQIDBA"}`, x), "wrong length for d"},
		{"ShouldRejectLongD", fmt.Sprintf(`{"kty":"OKP","crv":"X25519","x":%q,"d":%q}`, x, long), "wrong length for d"},
		{"ShouldRejectMismatch", fmt.Sprintf(`{"kty":"OKP","crv":"X25519","x":%q,"d":%q}`, other, d), "x does not match d"},
		{"ShouldRejectX448", fmt.Sprintf(`{"kty":"OKP","crv":"X448","x":%q}`, encode(make([]byte, 56))), ErrUnsupportedKeyType.Error()},
		{"ShouldRejectECKeyType", fmt.Sprintf(`{"kty":"EC","crv":"X25519","x":%q}`, x), ErrUnsupportedEllipticCurve.Error()},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var parsed JSONWebKey
			assert.ErrorContains(t, json.Unmarshal([]byte(tc.data), &parsed), tc.err)
		})
	}
}

// TestX25519JWKCertificate checks that a chain is refused, including one which is issued for the key: crypto/x509 does
// not decode the X25519 subject key of a certificate, so it can never be shown to match.
func TestX25519JWKCertificate(t *testing.T) {
	key := newX25519TestKey(t)

	spki, err := x509.MarshalPKIXPublicKey(key.PublicKey())
	require.NoError(t, err)

	// CreateCertificate refuses an X25519 subject key, so it is put into an existing certificate instead.
	var tbs struct {
		Raw          asn1.RawContent
		Version      asn1.RawValue `asn1:"optional,explicit,tag:0"`
		SerialNumber *big.Int
		Algorithm    pkix.AlgorithmIdentifier
		Issuer       asn1.RawValue
		Validity     asn1.RawValue
		Subject      asn1.RawValue
		PublicKey    asn1.RawValue
		Extensions   asn1.RawValue `asn1:"optional,explicit,tag:3"`
	}

	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &ecTestKey256.PublicKey, ecTestKey256)
	require.NoError(t, err)
	unrelated, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	_, err = asn1.Unmarshal(unrelated.RawTBSCertificate, &tbs)
	require.NoError(t, err)

	tbs.Raw, tbs.PublicKey = nil, asn1.RawValue{FullBytes: spki}
	der, err = asn1.Marshal(tbs)
	require.NoError(t, err)

	der, err = asn1.Marshal(struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{asn1.RawValue{FullBytes: der}, tbs.Algorithm, asn1.BitString{Bytes: unrelated.Signature, BitLength: 8 * len(unrelated.Signature)}})
	require.NoError(t, err)
	issued, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.Equal(t, spki, issued.RawSubjectPublicKeyInfo)

	for name, cert := range map[string]*x509.Certificate{"Unrelated": unrelated, "Issued": issued} {
		for _, k := range []any{key, key.PublicKey()} {
			t.Run(fmt.Sprintf("%s/%T", name, k), func(t *testing.T) {
				_, err := json.Marshal(JSONWebKey{Key: k, Certificates: []*x509.Certificate{cert}})
				assert.ErrorContains(t, err, "do not match")

				data, err := json.Marshal(JSONWebKey{Key: k})
				require.NoError(t, err)

				data = append(data[:len(data)-1], fmt.Sprintf(`,"x5c":[%q]}`, base64.StdEncoding.EncodeToString(cert.Raw))...)

				var parsed JSONWebKey
				assert.ErrorContains(t, json.Unmarshal(data, &parsed), "do not match")
			})
		}
	}
}

func TestX25519RoundTrip(t *testing.T) {
	private := newX25519TestKey(t)
	apu, apv := []byte("Alice"), []byte("Bob")

	for _, alg := range x25519Algs {
		for _, enc := range x25519Encs {
			for _, party := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/%t", alg, enc, party), func(t *testing.T) {
					opts := &EncrypterOptions{}
					if party {
						opts.WithHeader("apu", base64.RawURLEncoding.EncodeToString(apu)).WithHeader("apv", base64.RawURLEncoding.EncodeToString(apv))
					}

					jwk := JSONWebKey{Key: private, KeyID: "kid", Algorithm: string(alg), Use: "enc"}

					encrypter, err := NewEncrypter(enc, Recipient{Algorithm: alg, Key: jwk.Public()}, opts)
					require.NoError(t, err)
					obj, err := encrypter.Encrypt([]byte("plaintext"))
					require.NoError(t, err)
					token, err := obj.CompactSerialize()
					require.NoError(t, err)

					parsed, err := ParseEncryptedCompact(token, []KeyAlgorithm{alg}, []ContentEncryption{enc})
					require.NoError(t, err)
					assert.Equal(t, "kid", parsed.Header.KeyID)

					for _, key := range []any{private, jwk, &jwk, &JSONWebKeySet{Keys: []JSONWebKey{jwk}}} {
						out, err := parsed.Decrypt(key)
						require.NoError(t, err, "%T", key)
						assert.Equal(t, "plaintext", string(out))
					}

					_, err = parsed.Decrypt(newX25519TestKey(t))
					assert.ErrorIs(t, err, ErrCryptoFailure)
				})
			}
		}
	}
}

// TestX25519IndependentKDF derives the key of a message this package encrypted without its key agreement code.
func TestX25519IndependentKDF(t *testing.T) {
	private := newX25519TestKey(t)

	opts := (&EncrypterOptions{}).WithHeader("apu", base64.RawURLEncoding.EncodeToString([]byte("Alice"))).WithHeader("apv", base64.RawURLEncoding.EncodeToString([]byte("Bob")))

	for alg, size := range map[KeyAlgorithm]int{ECDH_ES: 16, ECDH_ES_A128KW: 16, ECDH_ES_A192KW: 24, ECDH_ES_A256KW: 32} {
		t.Run(string(alg), func(t *testing.T) {
			encrypter, err := NewEncrypter(A128GCM, Recipient{Algorithm: alg, Key: private.PublicKey()}, opts)
			require.NoError(t, err)
			obj, err := encrypter.Encrypt([]byte("plaintext"))
			require.NoError(t, err)

			headers := obj.mergedHeaders(&obj.recipients[0])

			var epk map[string]string
			require.NoError(t, json.Unmarshal(*headers[headerEPK], &epk))
			assert.Len(t, epk, 3)
			assert.Equal(t, "OKP", epk["kty"])
			assert.Equal(t, "X25519", epk["crv"])

			x, err := base64.RawURLEncoding.DecodeString(epk["x"])
			require.NoError(t, err)
			ephemeral, err := ecdh.X25519().NewPublicKey(x)
			require.NoError(t, err)
			z, err := private.ECDH(ephemeral)
			require.NoError(t, err)

			algID := string(alg)
			if alg == ECDH_ES {
				algID = string(A128GCM)
			}

			cek := independentECDHES(z, algID, []byte("Alice"), []byte("Bob"), size)

			if alg != ECDH_ES {
				block, err := aes.NewCipher(cek)
				require.NoError(t, err)
				cek, err = josecipher.KeyUnwrap(block, obj.recipients[0].encryptedKey)
				require.NoError(t, err)
			} else {
				assert.Empty(t, obj.recipients[0].encryptedKey)
			}

			authData, err := obj.computeAuthData()
			require.NoError(t, err)
			plaintext, err := getContentCipher(A128GCM).decrypt(cek, authData, &aeadParts{iv: obj.iv, ciphertext: obj.ciphertext, tag: obj.tag})
			require.NoError(t, err)
			assert.Equal(t, "plaintext", string(plaintext))
		})
	}
}

func TestX25519MultiRecipient(t *testing.T) {
	first, second := newX25519TestKey(t), newX25519TestKey(t)

	encrypter, err := NewMultiEncrypter(A256GCM, []Recipient{
		{Algorithm: ECDH_ES_A128KW, Key: first.PublicKey(), KeyID: "first"},
		{Algorithm: ECDH_ES_A256KW, Key: &JSONWebKey{Key: second.PublicKey(), KeyID: "second"}},
		{Algorithm: ECDH_ES_A256KW, Key: &ecTestKey256.PublicKey, KeyID: "ec"},
	}, nil)
	require.NoError(t, err)
	obj, err := encrypter.Encrypt([]byte("plaintext"))
	require.NoError(t, err)

	parsed, err := ParseEncryptedJSON(obj.FullSerialize(), x25519Algs, x25519Encs)
	require.NoError(t, err)

	for i, key := range []any{first, second, ecTestKey256} {
		index, _, out, err := parsed.DecryptMulti(key)
		require.NoError(t, err)
		assert.Equal(t, i, index)
		assert.Equal(t, "plaintext", string(out))
	}

	_, err = NewMultiEncrypter(A256GCM, []Recipient{{Algorithm: ECDH_ES, Key: first.PublicKey()}}, nil)
	assert.ErrorContains(t, err, "not supported in multi-recipient mode")
}

func TestX25519UnusableKeys(t *testing.T) {
	p256, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)

	x25519 := newX25519TestKey(t)

	testCases := []struct {
		name            string
		public, private any
	}{
		{"ShouldRejectNil", (*ecdh.PublicKey)(nil), (*ecdh.PrivateKey)(nil)},
		{"ShouldRejectZeroValue", &ecdh.PublicKey{}, &ecdh.PrivateKey{}},
		{"ShouldRejectNISTCurve", p256.PublicKey(), p256},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			for _, key := range []any{tc.public, tc.private} {
				jwk := &JSONWebKey{Key: key, Certificates: testCertificates}

				assert.False(t, jwk.Valid())
				assert.False(t, jwk.IsPublic())

				public := jwk.Public()
				assert.Nil(t, public.Key)

				_, err := json.Marshal(jwk)
				assert.Error(t, err)
				_, err = jwk.Thumbprint(crypto.SHA256)
				assert.Error(t, err)
				_, err = NewSigner(SigningKey{Algorithm: EdDSA, Key: key}, nil)
				assert.Error(t, err)
				_, err = newVerifier(key, Limits{})
				assert.Error(t, err)

				for _, alg := range x25519Algs {
					_, err = NewEncrypter(A128GCM, Recipient{Algorithm: alg, Key: key}, nil)
					assert.Error(t, err)
					_, err = NewEncrypter(A128GCM, Recipient{Algorithm: alg, Key: jwk}, nil)
					assert.Error(t, err)
					_, err = NewMultiEncrypter(A128GCM, []Recipient{{Algorithm: alg, Key: key}}, nil)
					assert.Error(t, err)
				}
			}

			for _, alg := range x25519Algs {
				encrypter, err := NewEncrypter(A128GCM, Recipient{Algorithm: alg, Key: x25519.PublicKey()}, nil)
				require.NoError(t, err)
				obj, err := encrypter.Encrypt([]byte("plaintext"))
				require.NoError(t, err)

				for _, key := range []any{tc.public, tc.private, &JSONWebKey{Key: tc.private}} {
					_, err = obj.Decrypt(key)
					assert.Error(t, err)
					_, _, _, err = obj.DecryptMulti(key)
					assert.Error(t, err)
				}
			}
		})
	}
}

// TestX25519KeyMixing checks that a key is only used with the algorithms of its subtype, as RFC 8037 Sections 3.1 and
// 3.2 require, and that a key agreement only takes place on one curve.
func TestX25519KeyMixing(t *testing.T) {
	private := newX25519TestKey(t)

	for _, alg := range x25519Algs {
		_, err := NewEncrypter(A128GCM, Recipient{Algorithm: alg, Key: ed25519PublicKey}, nil)
		assert.ErrorIs(t, err, ErrUnsupportedKeyType)
		_, err = NewEncrypter(A128GCM, Recipient{Algorithm: alg, Key: private}, nil)
		assert.ErrorIs(t, err, ErrUnsupportedKeyType)
	}

	for _, alg := range []KeyAlgorithm{RSA_OAEP, A128KW, DIRECT, HPKE_9_KE} {
		_, err := NewEncrypter(A128GCM, Recipient{Algorithm: alg, Key: private.PublicKey()}, nil)
		assert.Error(t, err, "%s", alg)
	}

	for _, jwk := range []JSONWebKey{
		{Key: private.PublicKey(), Use: "sig"},
		{Key: private.PublicKey(), KeyOps: []string{"wrapKey"}},
		{Key: private.PublicKey(), Algorithm: string(ECDH_ES_A256KW)},
	} {
		_, err := NewEncrypter(A128GCM, Recipient{Algorithm: ECDH_ES, Key: jwk}, nil)
		assert.ErrorIs(t, err, ErrUnsuitableKey)
	}

	for _, alg := range []SignatureAlgorithm{EdDSA, Ed25519, ES256, HS256, ML_DSA_44} {
		for _, key := range []any{private, private.PublicKey(), &JSONWebKey{Key: private}} {
			_, err := NewSigner(SigningKey{Algorithm: alg, Key: key}, nil)
			assert.Error(t, err, "%s", alg)
		}

		assert.ErrorIs(t, checkOpaquePublicKey(&JSONWebKey{Key: private.PublicKey()}, alg, Limits{}), ErrUnsupportedAlgorithm)
	}

	signer, err := NewSigner(SigningKey{Algorithm: EdDSA, Key: ed25519PrivateKey}, nil)
	require.NoError(t, err)
	jws, err := signer.Sign([]byte("payload"))
	require.NoError(t, err)
	_, err = jws.Verify(private.PublicKey())
	assert.Error(t, err)

	for _, alg := range x25519Algs {
		x, err := NewEncrypter(A128GCM, Recipient{Algorithm: alg, Key: private.PublicKey()}, nil)
		require.NoError(t, err)
		obj, err := x.Encrypt([]byte("plaintext"))
		require.NoError(t, err)
		_, err = obj.Decrypt(ecTestKey256)
		assert.Error(t, err)
		_, err = obj.Decrypt(ed25519PrivateKey)
		assert.Error(t, err)

		ec, err := NewEncrypter(A128GCM, Recipient{Algorithm: alg, Key: &ecTestKey256.PublicKey}, nil)
		require.NoError(t, err)
		obj, err = ec.Encrypt([]byte("plaintext"))
		require.NoError(t, err)
		_, err = obj.Decrypt(private)
		assert.Error(t, err)
	}
}

func TestX25519LowOrderPoints(t *testing.T) {
	private := newX25519TestKey(t)

	one := make([]byte, 32)
	one[0] = 1

	for name, point := range map[string][]byte{"Zero": make([]byte, 32), "One": one} {
		t.Run(name, func(t *testing.T) {
			low, err := ecdh.X25519().NewPublicKey(point)
			require.NoError(t, err)

			epk, err := json.Marshal(JSONWebKey{Key: low})
			require.NoError(t, err)

			for _, alg := range x25519Algs {
				encrypter, err := NewEncrypter(A128GCM, Recipient{Algorithm: alg, Key: low}, nil)
				require.NoError(t, err)
				_, err = encrypter.Encrypt([]byte("plaintext"))
				assert.ErrorContains(t, err, "invalid X25519 public key")

				headers := rawHeader{}
				require.NoError(t, headers.set(headerAlgorithm, alg))
				require.NoError(t, headers.set(headerEncryption, A128GCM))
				headers[headerEPK] = makeRawMessage(epk)

				recipient := &recipientInfo{}
				if alg != ECDH_ES {
					recipient.encryptedKey = make([]byte, 24)
				}

				_, err = (&x25519KeyDecrypter{privateKey: private}).decryptKey(headers, recipient, randomKeyGenerator{size: 16})
				assert.ErrorContains(t, err, "invalid public key in epk header")
			}
		})
	}
}

func TestX25519DecryptRejectsHeaders(t *testing.T) {
	private := newX25519TestKey(t)
	decrypter := &x25519KeyDecrypter{privateKey: private}
	public := private.PublicKey()

	epk := func(key any) *json.RawMessage {
		data, err := json.Marshal(JSONWebKey{Key: key})
		require.NoError(t, err)

		return makeRawMessage(data)
	}

	testCases := []struct {
		name   string
		header rawHeader
		err    string
	}{
		{"ShouldRejectMissingEPK", rawHeader{}, "missing epk header"},
		{"ShouldRejectPrivateEPK", rawHeader{headerEPK: epk(private)}, "invalid epk header"},
		{"ShouldRejectECEPK", rawHeader{headerEPK: epk(&ecTestKey256.PublicKey)}, "invalid public key in epk header"},
		{"ShouldRejectEd25519EPK", rawHeader{headerEPK: epk(ed25519.PublicKey(ed25519PublicKey))}, "invalid public key in epk header"},
		{"ShouldRejectInvalidAPU", rawHeader{headerEPK: epk(public), headerAPU: makeRawMessage([]byte(`1`))}, "invalid apu header"},
		{"ShouldRejectInvalidAPV", rawHeader{headerEPK: epk(public), headerAPV: makeRawMessage([]byte(`1`))}, "invalid apv header"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, tc.header.set(headerAlgorithm, ECDH_ES))
			_, err := decrypter.decryptKey(tc.header, &recipientInfo{}, randomKeyGenerator{size: 16})
			assert.ErrorContains(t, err, tc.err)
		})
	}

	headers := rawHeader{headerEPK: epk(public)}
	require.NoError(t, headers.set(headerAlgorithm, ECDH_ES))
	_, err := decrypter.decryptKey(headers, &recipientInfo{encryptedKey: []byte{1}}, randomKeyGenerator{size: 16})
	assert.ErrorContains(t, err, "must be empty for ECDH-ES")
	_, err = decrypter.decryptKey(headers, nil, randomKeyGenerator{size: 16})
	assert.ErrorContains(t, err, "missing recipient")

	require.NoError(t, headers.set(headerAlgorithm, ECDH_ES_A128KW))
	_, err = decrypter.decryptKey(headers, &recipientInfo{}, nil)
	assert.ErrorContains(t, err, "missing JWE Encrypted Key")

	require.NoError(t, headers.set(headerAlgorithm, RSA_OAEP))
	_, err = decrypter.decryptKey(headers, &recipientInfo{}, nil)
	assert.ErrorIs(t, err, ErrUnsupportedAlgorithm)
}
