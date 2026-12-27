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

func setLimit(t *testing.T, limit *int, value int) {
	t.Helper()

	old := *limit
	*limit = value

	t.Cleanup(func() { *limit = old })
}

func TestDefaultLimits(t *testing.T) {
	assert.Equal(t, 2048, MinRSAModulusBits)
	assert.Equal(t, 8192, MaxRSAModulusBits)
	assert.Equal(t, 10, MaxCertificateChainDepth)
}

func TestRSAModulusBounds(t *testing.T) {
	payload, cek := []byte("payload"), make([]byte, 32)
	bits := rsaTestKey.N.BitLen()

	signer := &rsaDecrypterSigner{privateKey: rsaTestKey}
	verifier := &rsaEncrypterVerifier{publicKey: &rsaTestKey.PublicKey}
	public, private := JSONWebKey{Key: &rsaTestKey.PublicKey}, JSONWebKey{Key: rsaTestKey}

	sig, err := signer.signPayload(payload, RS256)
	require.NoError(t, err)

	jek, err := verifier.encrypt(cek, RSA_OAEP_256)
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

	operations := map[string]func() error{
		"NewSigner": func() error {
			_, err := NewSigner(SigningKey{Algorithm: RS256, Key: rsaTestKey}, nil)
			return err
		},
		"NewEncrypter": func() error {
			_, err := NewEncrypter(A128GCM, Recipient{Algorithm: RSA_OAEP, Key: &rsaTestKey.PublicKey}, nil)
			return err
		},
		"Sign":    func() error { _, err := signer.signPayload(payload, RS256); return err },
		"Verify":  func() error { return verifier.verifyPayload(payload, sig.Signature, RS256) },
		"Encrypt": func() error { _, err := verifier.encrypt(cek, RSA_OAEP_256); return err },
		"Decrypt": func() error {
			_, err := signer.decrypt(jek, RSA_OAEP_256, randomKeyGenerator{size: len(cek)})
			return err
		},
		"Opaque":            func() error { return checkOpaquePublicKey(&public, RS256) },
		"MarshalPublic":     func() error { _, err := public.MarshalJSON(); return err },
		"MarshalPrivate":    func() error { _, err := private.MarshalJSON(); return err },
		"UnmarshalPublic":   func() error { return new(JSONWebKey).UnmarshalJSON(rawPublic) },
		"UnmarshalPrivate":  func() error { return new(JSONWebKey).UnmarshalJSON(rawPrivate) },
		"ThumbprintPublic":  func() error { _, err := public.Thumbprint(crypto.SHA256); return err },
		"ThumbprintPrivate": func() error { _, err := private.Thumbprint(crypto.SHA256); return err },
		"Certificates":      func() error { _, err := Header{certificates: leaf}.Certificates(opts); return err },
		"CertificatesFromOptions": func() error {
			_, err := Header{certificates: mixed[:1]}.Certificates(mixedOpts)
			return err
		},
		"JWKCertificates": func() error {
			_, err := (JSONWebKey{Key: &ecTestKey256.PublicKey, Certificates: mixed}).MarshalJSON()
			return err
		},
	}

	for name, operation := range operations {
		t.Run(name, func(t *testing.T) {
			setLimit(t, &MinRSAModulusBits, bits)
			setLimit(t, &MaxRSAModulusBits, bits)
			assert.NoError(t, operation(), "refused a key at both limits")

			MinRSAModulusBits, MaxRSAModulusBits = bits+1, bits+1
			err := operation()
			assert.ErrorIs(t, err, errRSAModulusTooSmall)
			assert.ErrorIs(t, err, ErrInvalidKeySize)
			assert.ErrorIs(t, err, ErrUnsupportedKeyType)

			MinRSAModulusBits, MaxRSAModulusBits = bits-1, bits-1
			err = operation()
			assert.ErrorIs(t, err, errRSAModulusTooLarge)
			assert.ErrorIs(t, err, ErrInvalidKeySize)
			assert.ErrorIs(t, err, ErrUnsupportedKeyType)
		})
	}

	t.Run("Valid", func(t *testing.T) {
		setLimit(t, &MinRSAModulusBits, bits)
		setLimit(t, &MaxRSAModulusBits, bits)
		assert.True(t, public.Valid())
		assert.True(t, private.Valid())

		for _, limit := range []int{bits - 1, bits + 1} {
			MinRSAModulusBits, MaxRSAModulusBits = limit, limit
			assert.False(t, public.Valid())
			assert.False(t, private.Valid())
		}
	})

	t.Run("JWKSet", func(t *testing.T) {
		setLimit(t, &MinRSAModulusBits, bits+1)

		set, err := ParseJSONWebKeySet([]byte(`{"keys":[`+string(rawPublic)+`]}`), nil)
		require.NoError(t, err)
		assert.Empty(t, set.Keys, "a key which is too small is skipped")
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
			verify := func(chain []*x509.Certificate) ([][]*x509.Certificate, error) {
				root := len(chain) - 1
				opts := x509.VerifyOptions{Roots: x509.NewCertPool()}
				opts.Roots.AddCert(chain[root])

				return Header{certificates: chain[:root]}.Certificates(opts)
			}

			atLimit, _ := createTestChain(t, 10, newKey)
			chains, err := verify(atLimit)
			require.NoError(t, err)
			require.Len(t, chains, 1)
			assert.Len(t, chains[0], 10)

			overLimit, leafKey := createTestChain(t, 11, newKey)
			chains, err = verify(overLimit)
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

			setLimit(t, &MaxCertificateChainDepth, 11)

			chains, err = verify(overLimit)
			require.NoError(t, err)
			require.Len(t, chains, 1)
			assert.Len(t, chains[0], 11)

			raw, err := jwk.MarshalJSON()
			require.NoError(t, err)

			var parsed JSONWebKey
			require.NoError(t, parsed.UnmarshalJSON(raw))

			MaxCertificateChainDepth = 10
			assert.ErrorContains(t, parsed.UnmarshalJSON(raw), "too many certificates")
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

	setLimit(t, &MaxRSAModulusBits, 8193)

	raw, err := jwk.MarshalJSON()
	require.NoError(t, err)

	var parsed JSONWebKey
	require.NoError(t, parsed.UnmarshalJSON(raw))

	MaxRSAModulusBits = 8192
	assert.ErrorIs(t, parsed.UnmarshalJSON(raw), ErrUnsupportedKeyType)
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
