// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose/internal/json"
)

func TestDefaultLimits(t *testing.T) {
	for name, limits := range map[string]Limits{
		"Zero":     {},
		"Negative": {-1, -1, -1, -1, -1, -1},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, 2048, limits.minRSAModulusBits())
			assert.Equal(t, 8192, limits.maxRSAModulusBits())
			assert.Equal(t, 10, limits.maxCertificateChainDepth())
			assert.Equal(t, 32, limits.maxSignatures())
			assert.Equal(t, 32, limits.maxRecipients())
			assert.Equal(t, 32, limits.maxRSADecryptions())
		})
	}
}

func TestWithLimits(t *testing.T) {
	assert.Equal(t, Limits{}, limitsFrom(nil))
	assert.Equal(t, Limits{}, limitsFrom([]Option{nil}))
	assert.Equal(t, Limits{MaxSignatures: 2}, limitsFrom([]Option{WithLimits(Limits{MaxRecipients: 1}), WithLimits(Limits{MaxSignatures: 2})}))
}

func exactRSA(bits int) Limits {
	return Limits{MinRSAModulusBits: bits, MaxRSAModulusBits: bits}
}

func TestRSAModulusBounds(t *testing.T) {
	payload, cek := []byte("payload"), make([]byte, 32)
	bits := rsaTestKey.N.BitLen()

	public, private := JSONWebKey{Key: &rsaTestKey.PublicKey}, JSONWebKey{Key: rsaTestKey}

	signer, err := NewSigner(SigningKey{Algorithm: RS256, Key: rsaTestKey}, &SignerOptions{EmbedJWK: true})
	require.NoError(t, err)
	signed, err := signer.Sign(payload)
	require.NoError(t, err)
	jws, err := signed.CompactSerialize()
	require.NoError(t, err)

	sig, err := (rsaDecrypterSigner{privateKey: rsaTestKey}).signPayload(payload, RS256)
	require.NoError(t, err)

	jek, err := (rsaEncrypterVerifier{publicKey: &rsaTestKey.PublicKey}).encrypt(cek, RSA_OAEP_256)
	require.NoError(t, err)

	rawPublic, err := public.MarshalJSON()
	require.NoError(t, err)

	rawPrivate, err := private.MarshalJSON()
	require.NoError(t, err)

	leaf, _ := createTestChain(t, 1, func() crypto.Signer { return rsaTestKey })
	opts := x509.VerifyOptions{Roots: x509.NewCertPool()}
	opts.Roots.AddCert(leaf[0])

	// An EC leaf issued by an RSA root which only the options have, so only the verified chain has the RSA key.
	first := true
	mixed, _ := createTestChain(t, 2, func() crypto.Signer {
		if first {
			first = false
			return rsaTestKey
		}

		return ecTestKey256
	})
	mixedOpts := x509.VerifyOptions{Roots: x509.NewCertPool()}
	mixedOpts.Roots.AddCert(mixed[1])

	operations := map[string]func(limits Limits) error{
		"NewSigner": func(limits Limits) error {
			_, err := NewSigner(SigningKey{Algorithm: RS256, Key: rsaTestKey}, &SignerOptions{Limits: limits})
			return err
		},
		"NewEncrypter": func(limits Limits) error {
			_, err := NewEncrypter(A128GCM, Recipient{Algorithm: RSA_OAEP, Key: &rsaTestKey.PublicKey}, &EncrypterOptions{Limits: limits})
			return err
		},
		"Sign": func(limits Limits) error {
			_, err := (rsaDecrypterSigner{privateKey: rsaTestKey, limits: limits}).signPayload(payload, RS256)
			return err
		},
		"Verify": func(limits Limits) error {
			return (rsaEncrypterVerifier{publicKey: &rsaTestKey.PublicKey, limits: limits}).verifyPayload(payload, sig.Signature, RS256)
		},
		"Encrypt": func(limits Limits) error {
			_, err := (rsaEncrypterVerifier{publicKey: &rsaTestKey.PublicKey, limits: limits}).encrypt(cek, RSA_OAEP_256)
			return err
		},
		"Decrypt": func(limits Limits) error {
			_, err := (rsaDecrypterSigner{privateKey: rsaTestKey, limits: limits}).decrypt(jek, RSA_OAEP_256, randomKeyGenerator{size: len(cek)})
			return err
		},
		"Opaque":        func(limits Limits) error { return checkOpaquePublicKey(&public, RS256, limits) },
		"MarshalPublic": func(limits Limits) error { _, err := MarshalJSONWebKey(public, WithLimits(limits)); return err },
		"MarshalPrivate": func(limits Limits) error {
			_, err := MarshalJSONWebKey(private, WithLimits(limits))
			return err
		},
		"UnmarshalPublic": func(limits Limits) error {
			_, err := UnmarshalJSONWebKey(rawPublic, WithLimits(limits))
			return err
		},
		"UnmarshalPrivate": func(limits Limits) error {
			_, err := UnmarshalJSONWebKey(rawPrivate, WithLimits(limits))
			return err
		},
		"ThumbprintPublic": func(limits Limits) error {
			_, err := public.Thumbprint(crypto.SHA256, WithLimits(limits))
			return err
		},
		"ThumbprintPrivate": func(limits Limits) error {
			_, err := private.Thumbprint(crypto.SHA256, WithLimits(limits))
			return err
		},
		"EmbeddedJWK": func(limits Limits) error {
			_, err := ParseSignedCompact(jws, []SignatureAlgorithm{RS256}, WithLimits(limits))
			return err
		},
		"Certificates": func(limits Limits) error {
			_, err := Header{certificates: leaf, limits: limits}.Certificates(opts)
			return err
		},
		"CertificatesFromOptions": func(limits Limits) error {
			_, err := Header{certificates: mixed[:1], limits: limits}.Certificates(mixedOpts)
			return err
		},
		"JWKCertificates": func(limits Limits) error {
			_, err := MarshalJSONWebKey(JSONWebKey{Key: &ecTestKey256.PublicKey, Certificates: mixed}, WithLimits(limits))
			return err
		},
	}

	for name, operation := range operations {
		t.Run(name, func(t *testing.T) {
			assert.NoError(t, operation(exactRSA(bits)), "refused a key at both limits")

			for limit, expected := range map[int]error{bits + 1: errRSAModulusTooSmall, bits - 1: errRSAModulusTooLarge} {
				if name == "JWKCertificates" && expected == errRSAModulusTooSmall {
					assert.NoError(t, operation(exactRSA(limit)), "the minimum does not apply to the certificates of a JWK")

					continue
				}

				err := operation(exactRSA(limit))
				assert.ErrorIs(t, err, expected)
				assert.ErrorIs(t, err, ErrInvalidKeySize)
				assert.ErrorIs(t, err, ErrUnsupportedKeyType)
			}
		})
	}

	t.Run("Valid", func(t *testing.T) {
		for limit, expected := range map[int]bool{bits - 1: false, bits: true, bits + 1: false} {
			assert.Equal(t, expected, public.Valid(WithLimits(exactRSA(limit))))
			assert.Equal(t, expected, private.Valid(WithLimits(exactRSA(limit))))
		}
	})

	t.Run("JWKSet", func(t *testing.T) {
		raw := []byte(`{"keys":[` + string(rawPublic) + `]}`)

		set, err := ParseJSONWebKeySet(raw, &JSONWebKeySetOptions{Limits: Limits{MinRSAModulusBits: bits + 1}})
		require.NoError(t, err)
		assert.Empty(t, set.Keys, "a key which is too small is skipped")

		set, err = ParseJSONWebKeySet(raw, &JSONWebKeySetOptions{})
		require.NoError(t, err)
		assert.Len(t, set.Keys, 1)
	})
}

// smallRSAKey is refused by the default limits.
func smallRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)

	return key
}

// The limits given when a message is created or parsed have to reach everything done with it, and nothing else.
func TestLimitsStayWithMessage(t *testing.T) {
	key := smallRSAKey(t)
	public := JSONWebKey{Key: &key.PublicKey}
	limits := Limits{MinRSAModulusBits: 1024}
	payload := []byte("payload")

	t.Run("JWS", func(t *testing.T) {
		signingKey := SigningKey{Algorithm: RS256, Key: key}
		algs := []SignatureAlgorithm{RS256}

		_, err := NewSigner(signingKey, nil)
		require.ErrorIs(t, err, ErrInvalidKeySize)

		for name, opts := range map[string]*SignerOptions{
			"EmbedJWK": {Limits: limits, EmbedJWK: true},
			"Value":    (&SignerOptions{Limits: limits}).WithHeader(headerJWK, public),
			"Pointer":  (&SignerOptions{Limits: limits}).WithHeader(headerJWK, &public),
		} {
			t.Run(name, func(t *testing.T) {
				signer, err := NewSigner(signingKey, opts)
				require.NoError(t, err)
				assert.Equal(t, limits, signer.Options().Limits)

				signed, err := signer.Sign(payload)
				require.NoError(t, err)
				_, err = signed.Verify(&key.PublicKey)
				require.NoError(t, err, "a message is verified with the limits it was created with")

				_, err = ParseSigned(signed.FullSerialize(), algs)
				assert.ErrorIs(t, err, ErrInvalidKeySize)

				parsed, err := ParseSigned(signed.FullSerialize(), algs, WithLimits(limits))
				require.NoError(t, err)
				_, err = parsed.Verify(parsed.Signatures[0].Header.JSONWebKey)
				assert.NoError(t, err)
				_, _, _, err = parsed.VerifyMulti(&key.PublicKey)
				assert.NoError(t, err)
			})
		}

		signer, err := NewSigner(signingKey, &SignerOptions{Limits: limits})
		require.NoError(t, err)
		signed, err := signer.Sign(payload)
		require.NoError(t, err)
		compact, err := signed.CompactSerialize()
		require.NoError(t, err)

		parsed, err := ParseSignedCompact(compact, algs)
		require.NoError(t, err)
		_, err = parsed.Verify(&key.PublicKey)
		assert.Error(t, err, "the defaults apply to a message parsed without limits")

		detached, err := signed.DetachedCompactSerialize()
		require.NoError(t, err)
		parsed, err = ParseDetached(detached, payload, algs, WithLimits(limits))
		require.NoError(t, err)
		assert.NoError(t, parsed.DetachedVerify(payload, &key.PublicKey))
	})

	t.Run("JWE", func(t *testing.T) {
		recipient := Recipient{Algorithm: RSA_OAEP, Key: &key.PublicKey}
		algs, encs := []KeyAlgorithm{RSA_OAEP}, []ContentEncryption{A128GCM}

		_, err := NewEncrypter(A128GCM, recipient, nil)
		require.ErrorIs(t, err, ErrInvalidKeySize)

		encrypter, err := NewEncrypter(A128GCM, recipient, (&EncrypterOptions{Limits: limits}).WithHeader(headerJWK, public))
		require.NoError(t, err)
		assert.Equal(t, limits, encrypter.Options().Limits)

		encrypted, err := encrypter.Encrypt(payload)
		require.NoError(t, err)
		_, err = encrypted.Decrypt(key)
		require.NoError(t, err)

		_, err = ParseEncrypted(encrypted.FullSerialize(), algs, encs)
		assert.ErrorIs(t, err, ErrInvalidKeySize)

		parsed, err := ParseEncrypted(encrypted.FullSerialize(), algs, encs, WithLimits(limits))
		require.NoError(t, err)
		decrypted, err := parsed.Decrypt(key)
		require.NoError(t, err)
		assert.Equal(t, payload, decrypted)

		_, header, _, err := parsed.DecryptMulti(key)
		require.NoError(t, err)
		assert.NotNil(t, header.JSONWebKey)
	})

	t.Run("JWK", func(t *testing.T) {
		_, err := json.Marshal(public)
		require.ErrorIs(t, err, ErrInvalidKeySize)

		raw, err := MarshalJSONWebKey(JSONWebKey{Key: key}, WithLimits(limits))
		require.NoError(t, err)
		require.ErrorIs(t, new(JSONWebKey).UnmarshalJSON(raw), ErrInvalidKeySize)

		parsed, err := UnmarshalJSONWebKey(raw, WithLimits(limits))
		require.NoError(t, err)
		assert.False(t, parsed.Valid(), "a key does not keep the limits it was parsed with")

		_, err = NewSigner(SigningKey{Algorithm: RS256, Key: parsed}, nil)
		assert.ErrorIs(t, err, ErrInvalidKeySize)
	})
}

// createTestChain returns a chain of the given number of certificates, from the leaf to the root, and the leaf's key.
func createTestChain(t *testing.T, length int, newKey func() crypto.Signer) ([]*x509.Certificate, crypto.Signer) {
	t.Helper()

	var (
		parent       *x509.Certificate
		key, signKey crypto.Signer
	)

	chain := make([]*x509.Certificate, length)

	for i := length - 1; i >= 0; i-- {
		key = newKey()

		template := &x509.Certificate{
			SerialNumber:          big.NewInt(int64(i + 1)),
			Subject:               pkix.Name{CommonName: fmt.Sprintf("certificate-%d", i)},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			BasicConstraintsValid: true,
			IsCA:                  i > 0,
		}

		if parent == nil {
			parent, signKey = template, key
		}

		der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signKey)
		require.NoError(t, err)

		chain[i], err = x509.ParseCertificate(der)
		require.NoError(t, err)

		parent, signKey = chain[i], key
	}

	return chain, key
}

func TestCertificateChainDepth(t *testing.T) {
	keyTypes := map[string]func() crypto.Signer{
		"RSA": func() crypto.Signer { return rsaTestKey },
		"EC": func() crypto.Signer {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)

			return key
		},
		"Ed25519": func() crypto.Signer {
			_, key, err := ed25519.GenerateKey(rand.Reader)
			require.NoError(t, err)

			return key
		},
	}

	for name, newKey := range keyTypes {
		t.Run(name, func(t *testing.T) {
			// The root is left out of x5c, as is usual, so only the verified chain exceeds the limit.
			verify := func(chain []*x509.Certificate, limits Limits) ([][]*x509.Certificate, error) {
				root := len(chain) - 1
				opts := x509.VerifyOptions{Roots: x509.NewCertPool()}
				opts.Roots.AddCert(chain[root])

				return Header{certificates: chain[:root], limits: limits}.Certificates(opts)
			}

			atLimit, _ := createTestChain(t, 10, newKey)
			chains, err := verify(atLimit, Limits{})
			require.NoError(t, err)
			require.Len(t, chains, 1)
			assert.Len(t, chains[0], 10)

			overLimit, leafKey := createTestChain(t, 11, newKey)
			chains, err = verify(overLimit, Limits{})
			assert.ErrorContains(t, err, "too many certificates in chain, got 11 and the limit is 10")
			assert.Empty(t, chains)

			// Certificates which come from the caller's options count as well.
			opts := x509.VerifyOptions{Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool()}
			opts.Roots.AddCert(overLimit[10])

			for _, cert := range overLimit[1:10] {
				opts.Intermediates.AddCert(cert)
			}

			_, err = Header{certificates: overLimit[:1]}.Certificates(opts)
			assert.ErrorContains(t, err, "too many certificates")

			// A shorter path to a trusted certificate is still found when a longer one is refused.
			opts.Roots.AddCert(overLimit[5])
			chains, err = Header{certificates: overLimit[:1]}.Certificates(opts)
			require.NoError(t, err)

			for _, chain := range chains {
				assert.LessOrEqual(t, len(chain), 10)
			}

			jwk := JSONWebKey{Key: leafKey.Public(), Certificates: overLimit}
			_, err = jwk.MarshalJSON()
			assert.ErrorContains(t, err, "too many certificates")

			limits := Limits{MaxCertificateChainDepth: 11}

			chains, err = verify(overLimit, limits)
			require.NoError(t, err)
			require.Len(t, chains, 1)
			assert.Len(t, chains[0], 11)

			raw, err := MarshalJSONWebKey(jwk, WithLimits(limits))
			require.NoError(t, err)

			_, err = UnmarshalJSONWebKey(raw, WithLimits(limits))
			require.NoError(t, err)

			_, err = UnmarshalJSONWebKey(raw)
			assert.ErrorContains(t, err, "too many certificates")
		})
	}
}

// The key of the JWK is small enough here, and only the certificate which issued it has one that is not.
func TestJWKCertificatesRespectMaxRSAModulusBits(t *testing.T) {
	n := new(big.Int).Lsh(big.NewInt(1), 8192)
	oversized := &rsa.PublicKey{N: n.SetBit(n, 0, 1), E: 65537}

	leaf, key := createTestChain(t, 1, func() crypto.Signer { return rsaTestKey })

	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "issuer"}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, oversized, rsaTestKey)
	require.NoError(t, err)
	issuer, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	jwk := JSONWebKey{Key: key.Public(), Certificates: []*x509.Certificate{leaf[0], issuer}}
	_, err = jwk.MarshalJSON()
	assert.ErrorIs(t, err, ErrUnsupportedKeyType)

	limits := Limits{MaxRSAModulusBits: 8193}

	raw, err := MarshalJSONWebKey(jwk, WithLimits(limits))
	require.NoError(t, err)

	_, err = UnmarshalJSONWebKey(raw, WithLimits(limits))
	require.NoError(t, err)

	_, err = UnmarshalJSONWebKey(raw)
	assert.ErrorIs(t, err, ErrUnsupportedKeyType)
}

// crypto/x509 parses a certificate with any positive RSA exponent, so the chain has to be checked for the ones which are
// refused in a JWK. The leaf matters most, as verifying the chain never uses its key.
func TestCertificatesRSAExponent(t *testing.T) {
	createCert := func(subject string, isCA bool, e int, parent *x509.Certificate) *x509.Certificate {
		template := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: subject},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			BasicConstraintsValid: true,
			IsCA:                  isCA,
		}
		if parent == nil {
			parent = template
		}

		der, err := x509.CreateCertificate(rand.Reader, template, parent, &rsa.PublicKey{N: rsaTestKey.N, E: e}, rsaTestKey)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)

		return cert
	}

	root := createCert("root", true, 65537, nil)
	opts := x509.VerifyOptions{Roots: x509.NewCertPool()}
	opts.Roots.AddCert(root)

	jwkLeaf := createCert("jwk-leaf", false, 65537, root)
	jwk := JSONWebKey{Key: &rsa.PublicKey{N: rsaTestKey.N, E: 65537}, Certificates: []*x509.Certificate{jwkLeaf}}
	raw, err := jwk.MarshalJSON()
	require.NoError(t, err)

	testCases := []struct {
		exponent int64
		valid    bool
	}{
		{1, false},
		{2, false},
		{3, true},
		{4, false},
		{65537, true},
		{1<<31 - 1, true},
		{1<<31 + 1, false},
	}

	for _, tc := range testCases {
		t.Run(fmt.Sprint(tc.exponent), func(t *testing.T) {
			if int64(int(tc.exponent)) != tc.exponent {
				t.Skip("the exponent does not fit in an int")
			}

			check := func(err error) {
				t.Helper()

				if tc.valid {
					assert.NoError(t, err)
				} else {
					assert.ErrorIs(t, err, errInvalidRSAExponent)
				}
			}

			leaf := createCert("leaf", false, int(tc.exponent), root)
			_, err := Header{certificates: []*x509.Certificate{leaf}}.Certificates(opts)
			check(err)

			issuer := createCert("issuer", true, int(tc.exponent), root)
			_, err = JSONWebKey{Key: jwk.Key, Certificates: []*x509.Certificate{jwkLeaf, issuer}}.MarshalJSON()
			check(err)

			var members map[string]any
			require.NoError(t, json.Unmarshal(raw, &members))
			members["x5c"] = []string{
				base64.StdEncoding.EncodeToString(jwkLeaf.Raw), base64.StdEncoding.EncodeToString(issuer.Raw),
			}
			encoded, err := json.Marshal(members)
			require.NoError(t, err)
			check(new(JSONWebKey).UnmarshalJSON(encoded))
		})
	}
}

// A JWK is used for its own key, so an issuer which is too weak to verify a chain with must not make it unusable.
func TestJWKAcceptsWeakIssuer(t *testing.T) {
	weak := smallRSAKey(t)
	keys := []crypto.Signer{weak, rsaTestKey}
	chain, _ := createTestChain(t, 2, func() crypto.Signer {
		key := keys[0]
		keys = keys[1:]

		return key
	})

	raw, err := json.Marshal(JSONWebKey{Key: &rsaTestKey.PublicKey, KeyID: "key", Certificates: chain})
	require.NoError(t, err)

	set, err := ParseJSONWebKeySet([]byte(`{"keys":[`+string(raw)+`]}`), nil)
	require.NoError(t, err)
	require.Len(t, set.Keys, 1)
	assert.Len(t, set.Keys[0].Certificates, 2)

	// The chain is trusted here, so the minimum applies.
	opts := x509.VerifyOptions{Roots: x509.NewCertPool()}
	opts.Roots.AddCert(chain[1])
	_, err = Header{certificates: chain[:1]}.Certificates(opts)
	assert.ErrorIs(t, err, errRSAModulusTooSmall)

	// The key of the JWK itself is still subject to it.
	_, err = json.Marshal(JSONWebKey{Key: &weak.PublicKey, Certificates: chain[1:]})
	assert.ErrorIs(t, err, errRSAModulusTooSmall)
}

func TestRSARejectsEvenModulus(t *testing.T) {
	even := &rsa.PublicKey{N: new(big.Int).Sub(rsaTestKey.N, big.NewInt(1)), E: 65537}
	jwk := JSONWebKey{Key: even}

	raw := []byte(`{"kty":"RSA","e":"AQAB","n":"` + newBuffer(even.N.Bytes()).base64() + `"}`)
	err := new(JSONWebKey).UnmarshalJSON(raw)
	assert.ErrorIs(t, err, errInvalidRSAModulus)
	assert.NotErrorIs(t, err, ErrUnsupportedKeyType, "the key is malformed rather than unsupported")

	_, err = jwk.MarshalJSON()
	assert.ErrorIs(t, err, errInvalidRSAModulus)
	_, err = jwk.Thumbprint(crypto.SHA256)
	assert.ErrorIs(t, err, errInvalidRSAModulus)
	assert.False(t, jwk.Valid())

	_, err = NewEncrypter(A128GCM, Recipient{Algorithm: RSA_OAEP, Key: even}, nil)
	assert.ErrorIs(t, err, errInvalidRSAModulus)
	assert.ErrorIs(t, checkOpaquePublicKey(&jwk, RS256, Limits{}), errInvalidRSAModulus)
}

func TestRSADecryptBudget(t *testing.T) {
	// Only the size of the key matters, so there is no need for one which works.
	decrypter := func(bits int) *rsaDecrypterSigner {
		n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))

		return &rsaDecrypterSigner{privateKey: &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: n.SetBit(n, 0, 1), E: 65537}}}
	}

	testCases := []struct {
		name     string
		bits     int
		limits   Limits
		expected int
	}{
		{"ShouldAllowEveryRecipientAt2048", 2048, Limits{}, 32},
		{"ShouldAllowEveryRecipientAt4096", 4096, Limits{}, 32},
		{"ShouldCountMoreAbove4096", 4097, Limits{}, 16},
		{"ShouldCountEightAt8192", 8192, Limits{}, 4},
		{"ShouldFollowMaxRecipients", 2048, Limits{MaxRecipients: 40}, 40},
		{"ShouldNotFollowLowerMaxRecipients", 2048, Limits{MaxRecipients: 1}, 32},
		{"ShouldUseLimit", 8192, Limits{MaxRSADecryptions: 80}, 10},
		{"ShouldUseLowerLimit", 2048, Limits{MaxRSADecryptions: 1}, 1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key := decrypter(tc.bits)
			size := key.privateKey.Size()

			for _, alg := range []KeyAlgorithm{RSA1_5, RSA_OAEP, RSA_OAEP_256, RSA_OAEP_384, RSA_OAEP_512} {
				budget := newDecryptBudget(tc.limits)

				headers := rawHeader{}
				require.NoError(t, headers.set(headerAlgorithm, alg))

				other := rawHeader{}
				require.NoError(t, other.set(headerAlgorithm, A128KW))

				for range tc.expected {
					// None of these reach the private key operation, so none of them count.
					require.NoError(t, budget.spend(key, other, &recipientInfo{encryptedKey: make([]byte, size)}))
					require.NoError(t, budget.spend(key, headers, &recipientInfo{encryptedKey: make([]byte, size+1)}))
					require.NoError(t, budget.spend(decrypter(1024), headers, &recipientInfo{encryptedKey: make([]byte, 128)}))

					require.NoError(t, budget.spend(key, headers, &recipientInfo{encryptedKey: make([]byte, size)}))
				}

				assert.ErrorIs(t, budget.spend(key, headers, &recipientInfo{encryptedKey: make([]byte, size)}), ErrRSAWorkLimit)
			}
		})
	}
}

func TestDecryptRespectsMaxRSADecryptions(t *testing.T) {
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	algs, encs := []KeyAlgorithm{RSA_OAEP}, []ContentEncryption{A128GCM}

	recipients := make([]Recipient, 32)
	for i := range recipients {
		recipients[i] = Recipient{Algorithm: RSA_OAEP, Key: &other.PublicKey}
	}

	recipients[31].Key = &rsaTestKey.PublicKey

	encrypter, err := NewMultiEncrypter(A128GCM, recipients, nil)
	require.NoError(t, err)
	encrypted, err := encrypter.Encrypt([]byte("payload"))
	require.NoError(t, err)

	parsed, err := ParseEncryptedJSON(encrypted.FullSerialize(), algs, encs)
	require.NoError(t, err)
	index, _, _, err := parsed.DecryptMulti(rsaTestKey)
	require.NoError(t, err, "the last recipient of the most there can be is still reached")
	assert.Equal(t, 31, index)

	parsed, err = ParseEncryptedJSON(encrypted.FullSerialize(), algs, encs, WithLimits(Limits{MaxRSADecryptions: 31}))
	require.NoError(t, err)
	_, _, _, err = parsed.DecryptMulti(rsaTestKey)
	assert.ErrorIs(t, err, ErrRSAWorkLimit)

	// A JWK Set can have several candidates for a single recipient.
	single, err := NewEncrypter(A128GCM, Recipient{Algorithm: RSA_OAEP, Key: &rsaTestKey.PublicKey, KeyID: "key"}, nil)
	require.NoError(t, err)
	encrypted, err = single.Encrypt([]byte("payload"))
	require.NoError(t, err)

	set := NewJSONWebKeySet(JSONWebKey{Key: other, KeyID: "key"}, JSONWebKey{Key: rsaTestKey, KeyID: "key"})

	for limit, expected := range map[int]error{1: ErrRSAWorkLimit, 2: nil} {
		parsed, err = ParseEncryptedJSON(encrypted.FullSerialize(), algs, encs, WithLimits(Limits{MaxRSADecryptions: limit}))
		require.NoError(t, err)
		_, err = parsed.Decrypt(set)
		assert.ErrorIs(t, err, expected)
	}
}
