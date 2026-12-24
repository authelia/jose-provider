/*-
 * Copyright 2014 Square Inc.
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

package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose/internal/json"
)

func TestEd25519(t *testing.T) {
	_, err := newEd25519Signer("XYZ", nil)
	assert.Same(t, ErrUnsupportedAlgorithm, err, "should return error on invalid algorithm")

	enc := new(edEncrypterVerifier)
	enc.publicKey = ed25519PublicKey
	err = enc.verifyPayload([]byte{}, []byte{}, "XYZ")
	assert.Same(t, ErrUnsupportedAlgorithm, err, "should return error on invalid algorithm")

	dec := new(edDecrypterSigner)
	dec.privateKey = ed25519PrivateKey
	_, err = dec.signPayload([]byte{}, "XYZ")
	assert.Same(t, ErrUnsupportedAlgorithm, err, "should return error on invalid algorithm")

	sig, err := dec.signPayload([]byte("This is a test"), "EdDSA")
	assert.NoError(t, err, "should not error trying to sign payload")
	assert.NotNil(t, sig.Signature, "Check the signature")
	err = enc.verifyPayload([]byte("This is a test"), sig.Signature, "EdDSA")
	assert.NoError(t, err, "should not error trying to verify payload")

	err = enc.verifyPayload([]byte("This is test number 2"), sig.Signature, "EdDSA")
	assert.Error(t, err, "should not error trying to verify payload")
}

func TestInvalidAlgorithmsRSA(t *testing.T) {
	_, err := newRSARecipient("XYZ", nil)
	assert.Same(t, ErrUnsupportedAlgorithm, err, "should return error on invalid algorithm")

	_, err = newRSASigner("XYZ", nil)
	assert.Same(t, ErrUnsupportedAlgorithm, err, "should return error on invalid algorithm")

	enc := new(rsaEncrypterVerifier)
	enc.publicKey = &rsaTestKey.PublicKey
	_, err = enc.encryptKey([]byte{}, "XYZ")
	assert.Same(t, ErrUnsupportedAlgorithm, err, "should return error on invalid algorithm")

	err = enc.verifyPayload([]byte{}, []byte{}, "XYZ")
	assert.Same(t, ErrUnsupportedAlgorithm, err, "should return error on invalid algorithm")

	dec := new(rsaDecrypterSigner)
	dec.privateKey = rsaTestKey
	_, err = dec.decrypt(make([]byte, 256), "XYZ", randomKeyGenerator{size: 16})
	assert.Same(t, ErrUnsupportedAlgorithm, err, "should return error on invalid algorithm")

	_, err = dec.signPayload([]byte{}, "XYZ")
	assert.Same(t, ErrUnsupportedAlgorithm, err, "should return error on invalid algorithm")
}

// RFC 7518 Section 3.5.
func TestRSAPSSVerifyRequiresSaltLengthEqualToHash(t *testing.T) {
	verifier := &rsaEncrypterVerifier{publicKey: &rsaTestKey.PublicKey}
	payload := []byte("payload")

	testCases := []struct {
		alg  SignatureAlgorithm
		hash crypto.Hash
	}{
		{PS256, crypto.SHA256},
		{PS384, crypto.SHA384},
		{PS512, crypto.SHA512},
	}

	for _, tc := range testCases {
		t.Run(string(tc.alg), func(t *testing.T) {
			hasher := tc.hash.New()
			hasher.Write(payload)
			hashed := hasher.Sum(nil)

			for _, saltLength := range []int{rsa.PSSSaltLengthAuto, 1, tc.hash.Size() - 1, tc.hash.Size() + 1} {
				sig, err := rsa.SignPSS(rand.Reader, rsaTestKey, tc.hash, hashed, &rsa.PSSOptions{SaltLength: saltLength})
				if err != nil {
					if fips140.Enabled() && saltLength > tc.hash.Size() {
						continue
					}

					require.Failf(t, "unexpected result", "err=%v", err)
				}

				// In FIPS 140 mode crypto/rsa caps the automatic salt length at the size of the hash.
				if fips140.Enabled() && saltLength == rsa.PSSSaltLengthAuto {
					err = verifier.verifyPayload(payload, sig, tc.alg)
					assert.NoError(t, err, "verifyPayload rejected the automatic salt length in FIPS 140 mode")

					continue
				}

				err = verifier.verifyPayload(payload, sig, tc.alg)
				assert.Error(t, err, "verifyPayload accepted a salt length of %d", saltLength)
			}

			sig, err := rsa.SignPSS(rand.Reader, rsaTestKey, tc.hash, hashed, &rsa.PSSOptions{SaltLength: tc.hash.Size()})
			require.NoError(t, err)

			err = verifier.verifyPayload(payload, sig, tc.alg)
			assert.NoError(t, err, "verifyPayload rejected a salt the size of the hash")
		})
	}
}

func TestECDHDecryptRejectsMalformedPrivateKey(t *testing.T) {
	keys := map[string]*ecdsa.PrivateKey{
		"Nil":      nil,
		"ZeroD":    {PublicKey: ecTestKey256.PublicKey, D: big.NewInt(0)},
		"DIsOrder": {PublicKey: ecTestKey256.PublicKey, D: elliptic.P256().Params().N},
		"NilD":     {PublicKey: ecTestKey256.PublicKey},
		"NilCurve": {PublicKey: ecdsa.PublicKey{X: ecTestKey256.X, Y: ecTestKey256.Y}, D: ecTestKey256.D},
	}

	for _, alg := range []KeyAlgorithm{ECDH_ES, ECDH_ES_A128KW} {
		encrypter, err := NewEncrypter(A128GCM, Recipient{Algorithm: alg, Key: &ecTestKey256.PublicKey}, nil)
		require.NoError(t, err)

		obj, err := encrypter.Encrypt([]byte("payload"))
		require.NoError(t, err)

		for name, key := range keys {
			t.Run(string(alg)+"/"+name, func(t *testing.T) {
				_, err := obj.Decrypt(key)
				assert.Error(t, err, "Decrypt accepted a malformed private key")
			})
		}
	}
}

func TestNewEncrypterRejectsECDHESToAPointNotOnTheCurve(t *testing.T) {
	key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(2)}

	for _, alg := range []KeyAlgorithm{ECDH_ES, ECDH_ES_A128KW} {
		_, err := NewEncrypter(A128GCM, Recipient{Algorithm: alg, Key: key}, nil)
		assert.Error(t, err, "NewEncrypter(%s) accepted a public key not on the curve", alg)
	}
}

// RFC 8017 Section 3.1.
func TestRSAKeyWithInvalidExponentIsRefusedOnEveryPath(t *testing.T) {
	for _, e := range []int{1, 2, 4, 65536} {
		t.Run(fmt.Sprint(e), func(t *testing.T) {
			priv := *rsaTestKey
			priv.PublicKey = rsa.PublicKey{N: rsaTestKey.N, E: e}

			if signer, err := NewSigner(SigningKey{Algorithm: RS256, Key: &priv}, nil); err == nil {
				_, err = signer.Sign([]byte("payload"))
				assert.ErrorIs(t, err, errInvalidRSAExponent, "Sign: got %v, want %v", err, errInvalidRSAExponent)
			} else if !errors.Is(err, errInvalidRSAExponent) {
				assert.Failf(t, "unexpected result", "NewSigner: got %v, want %v", err, errInvalidRSAExponent)
			}

			if encrypter, err := NewEncrypter(A128GCM, Recipient{Algorithm: RSA_OAEP_256, Key: &priv.PublicKey}, nil); err == nil {
				_, err = encrypter.Encrypt([]byte("payload"))
				assert.ErrorIs(t, err, errInvalidRSAExponent, "Encrypt: got %v, want %v", err, errInvalidRSAExponent)
			} else if !errors.Is(err, errInvalidRSAExponent) {
				assert.Failf(t, "unexpected result", "NewEncrypter: got %v, want %v", err, errInvalidRSAExponent)
			}

			verifier := rsaEncrypterVerifier{publicKey: &priv.PublicKey}
			err := verifier.verifyPayload([]byte("payload"), make([]byte, 256), RS256)
			assert.ErrorIs(t, err, errInvalidRSAExponent, "verifyPayload: got %v, want %v", err, errInvalidRSAExponent)

			decrypter := rsaDecrypterSigner{privateKey: &priv}
			_, err = decrypter.decrypt(make([]byte, 256), RSA_OAEP_256, randomKeyGenerator{size: 16})
			assert.ErrorIs(t, err, errInvalidRSAExponent, "decrypt: got %v, want %v", err, errInvalidRSAExponent)
		})
	}
}

type failingKeyGenerator struct{}

func (ctx failingKeyGenerator) keySize() int {
	return 0
}

func (ctx failingKeyGenerator) genKey() ([]byte, rawHeader, error) {
	return nil, rawHeader{}, errors.New("failed to generate key")
}

func TestPKCSKeyGeneratorFailure(t *testing.T) {
	dec := new(rsaDecrypterSigner)
	dec.privateKey = rsaTestKey
	generator := failingKeyGenerator{}
	_, err := dec.decrypt(make([]byte, 256), RSA1_5, generator)
	assert.Same(t, ErrCryptoFailure, err, "should return error on invalid algorithm")
}

func TestInvalidAlgorithmsEC(t *testing.T) {
	_, err := newECDHRecipient("XYZ", nil)
	assert.Same(t, ErrUnsupportedAlgorithm, err, "should return error on invalid algorithm")

	_, err = newECDSASigner("XYZ", nil)
	assert.Same(t, ErrUnsupportedAlgorithm, err, "should return error on invalid algorithm")

	enc := new(ecEncrypterVerifier)
	enc.publicKey = &ecTestKey256.PublicKey
	_, err = enc.encryptKey([]byte{}, "XYZ")
	assert.Same(t, ErrUnsupportedAlgorithm, err, "should return error on invalid algorithm")
}

func TestInvalidECKeyGen(t *testing.T) {
	gen := ecKeyGenerator{
		size:      16,
		algID:     "A128GCM",
		publicKey: &ecTestKey256.PublicKey,
	}

	assert.Equal(t, 16, gen.keySize(), "ec key generator reported incorrect key size")

	_, _, err := gen.genKey()
	assert.NoError(t, err, "ec key generator failed to generate key")
}

func TestInvalidECDecrypt(t *testing.T) {
	dec := ecDecrypterSigner{
		privateKey: ecTestKey256,
	}

	generator := randomKeyGenerator{size: 16}

	recipient := recipientInfo{
		// decryptKey will error out before the contents here matter
		encryptedKey: []byte("not used"),
	}
	// Missing epk header
	headers := rawHeader{}

	require.NoError(t, headers.set(headerAlgorithm, ECDH_ES))

	want := "go-jose/go-jose: missing epk header"
	_, err := dec.decryptKey(headers, &recipient, generator)
	assert.EqualError(t, err, want)

	// Invalid epk header
	invalid := json.RawMessage("invalid")
	headers["epk"] = &invalid

	want = "go-jose/go-jose: invalid epk header"
	_, err = dec.decryptKey(headers, &recipient, generator)
	assert.EqualError(t, err, want)
}

func TestDecryptWithIncorrectSize(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if !assert.NoError(t, err) {
		return
	}

	dec := new(rsaDecrypterSigner)
	dec.privateKey = priv
	aes := newAESGCM(16)

	keygen := randomKeyGenerator{
		size: aes.keySize(),
	}

	payload := make([]byte, 254)
	_, err = dec.decrypt(payload, RSA1_5, keygen)
	assert.Error(t, err, "Invalid payload size should return error")

	payload = make([]byte, 257)
	_, err = dec.decrypt(payload, RSA1_5, keygen)
	assert.Error(t, err, "Invalid payload size should return error")
}

func TestPKCSDecryptNeverFails(t *testing.T) {
	// We don't want RSA-PKCS1 v1.5 decryption to ever fail, in order to prevent
	// side-channel timing attacks (Bleichenbacher attack in particular).
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if !assert.NoError(t, err) {
		return
	}

	dec := new(rsaDecrypterSigner)
	dec.privateKey = priv
	aes := newAESGCM(16)

	keygen := randomKeyGenerator{
		size: aes.keySize(),
	}

	for i := 1; i < 50; i++ {
		payload := make([]byte, 256)
		_, err := io.ReadFull(rand.Reader, payload)
		if !assert.NoError(t, err, "Unable to get random data") {
			return
		}
		_, err = dec.decrypt(payload, RSA1_5, keygen)
		if !assert.NoError(t, err, "PKCS1v1.5 decrypt should never fail") {
			return
		}
	}
}

func BenchmarkPKCSDecryptWithValidPayloads(b *testing.B) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}

	enc := new(rsaEncrypterVerifier)
	enc.publicKey = &priv.PublicKey
	dec := new(rsaDecrypterSigner)
	dec.privateKey = priv
	aes := newAESGCM(32)

	b.StopTimer()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		plaintext := make([]byte, 32)
		_, err = io.ReadFull(rand.Reader, plaintext)
		if err != nil {
			panic(err)
		}

		ciphertext, err := enc.encrypt(plaintext, RSA1_5)
		if err != nil {
			panic(err)
		}

		keygen := randomKeyGenerator{
			size: aes.keySize(),
		}

		b.StartTimer()
		_, err = dec.decrypt(ciphertext, RSA1_5, keygen)
		b.StopTimer()
		if err != nil {
			panic(err)
		}
	}
}

func BenchmarkPKCSDecryptWithInvalidPayloads(b *testing.B) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}

	enc := new(rsaEncrypterVerifier)
	enc.publicKey = &priv.PublicKey
	dec := new(rsaDecrypterSigner)
	dec.privateKey = priv
	aes := newAESGCM(16)

	keygen := randomKeyGenerator{
		size: aes.keySize(),
	}

	b.StopTimer()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		plaintext := make([]byte, 16)
		_, err = io.ReadFull(rand.Reader, plaintext)
		if err != nil {
			panic(err)
		}

		ciphertext, err := enc.encrypt(plaintext, RSA1_5)
		if err != nil {
			panic(err)
		}

		// Do some simple scrambling
		ciphertext[128] ^= 0xFF

		b.StartTimer()
		_, err = dec.decrypt(ciphertext, RSA1_5, keygen)
		b.StopTimer()
		if err != nil {
			panic(err)
		}
	}
}

func TestInvalidEllipticCurve(t *testing.T) {
	signer256 := ecDecrypterSigner{privateKey: ecTestKey256}
	signer384 := ecDecrypterSigner{privateKey: ecTestKey384}
	signer521 := ecDecrypterSigner{privateKey: ecTestKey521}

	_, err := signer256.signPayload([]byte{}, ES384)
	assert.Error(t, err, "should not generate ES384 signature with P-256 key")
	_, err = signer256.signPayload([]byte{}, ES512)
	assert.Error(t, err, "should not generate ES512 signature with P-256 key")
	_, err = signer384.signPayload([]byte{}, ES256)
	assert.Error(t, err, "should not generate ES256 signature with P-384 key")
	_, err = signer384.signPayload([]byte{}, ES512)
	assert.Error(t, err, "should not generate ES512 signature with P-384 key")
	_, err = signer521.signPayload([]byte{}, ES256)
	assert.Error(t, err, "should not generate ES256 signature with P-521 key")
	_, err = signer521.signPayload([]byte{}, ES384)
	assert.Error(t, err, "should not generate ES384 signature with P-521 key")
}

func TestInvalidECPublicKey(t *testing.T) {
	// Invalid key
	invalid := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     fromBase64Int("MTEx"),
			Y:     fromBase64Int("MTEx"),
		},
		D: fromBase64Int("0_NxaRPUMQoAJt50Gz8YiTr8gRTwyEaCumd-MToTmIo"),
	}

	recipient := recipientInfo{
		// encryptedKey must be non-empty to pass initial checks, but the actual
		// bytes don't matter because we'll error out before using them.
		encryptedKey: []byte("not used"),
	}

	headers := rawHeader{}

	require.NoError(t, headers.set(headerAlgorithm, ECDH_ES))

	headers[headerEPK] = makeRawMessage([]byte(`{"kty":"EC","crv":"P-256","x":"` +
		newFixedSizeBuffer(invalid.X.Bytes(), 32).base64() + `","y":"` +
		newFixedSizeBuffer(invalid.Y.Bytes(), 32).base64() + `"}`))

	dec := ecDecrypterSigner{
		privateKey: ecTestKey256,
	}

	_, err := dec.decryptKey(headers, &recipient, randomKeyGenerator{size: 16})
	require.Error(t, err, "decrypter accepted JWS with invalid ECDH public key")

	want := "go-jose/go-jose: invalid epk header"
	assert.Equal(t, want, err.Error(), "decryptKey with invalid ECDH public key: got %q, want %q", err, want)
}

func TestInvalidAlgorithmEC(t *testing.T) {
	err := ecEncrypterVerifier{publicKey: &ecTestKey256.PublicKey}.verifyPayload([]byte{}, []byte{}, "XYZ")
	require.Same(t, ErrUnsupportedAlgorithm, err, "should not accept invalid/unsupported algorithm")
}

func TestECDHDecryptKeyRejectsEPKOnAnotherCurve(t *testing.T) {
	testCases := []struct {
		name string
		epk  *ecdsa.PublicKey
		err  string
	}{
		{"ShouldAcceptMatchingCurve", &ecTestKey256.PublicKey, ""},
		{"ShouldRejectLargerCurve", &ecTestKey384.PublicKey, "go-jose/go-jose: invalid public key in epk header"},
		{"ShouldRejectSmallerCurve", &ecTestKey521.PublicKey, "go-jose/go-jose: invalid public key in epk header"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			headers := rawHeader{}

			require.NoError(t, headers.set(headerEPK, &JSONWebKey{Key: tc.epk}))
			require.NoError(t, headers.set(headerAlgorithm, ECDH_ES))

			ctx := ecDecrypterSigner{privateKey: ecTestKey256}

			_, err := ctx.decryptKey(headers, &recipientInfo{}, randomKeyGenerator{size: 16})

			if tc.err == "" {
				require.NoError(t, err)

				return
			}

			require.Error(t, err, "accepted an epk header on another curve")

			assert.Equal(t, tc.err, err.Error())
		})
	}
}

// RFC 7518 Section 3.4 pairs each ECDSA algorithm with exactly one curve.
func TestECDSAVerifyRejectsWrongCurveForAlgorithm(t *testing.T) {
	testCases := []struct {
		alg       SignatureAlgorithm
		curve     elliptic.Curve
		hash      crypto.Hash
		sigOctets int
	}{
		{ES384, elliptic.P256(), crypto.SHA384, 48},
		{ES512, elliptic.P256(), crypto.SHA512, 66},
		{ES512, elliptic.P384(), crypto.SHA512, 66},
	}

	for _, tc := range testCases {
		t.Run(fmt.Sprintf("%s_with_%s", tc.alg, tc.curve.Params().Name), func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			require.NoError(t, err)

			payload := []byte("payload")
			hasher := tc.hash.New()
			hasher.Write(payload)

			r, s, err := ecdsa.Sign(rand.Reader, key, hasher.Sum(nil))
			require.NoError(t, err)

			signature := make([]byte, 2*tc.sigOctets)
			r.FillBytes(signature[:tc.sigOctets])
			s.FillBytes(signature[tc.sigOctets:])

			verifier := &ecEncrypterVerifier{publicKey: &key.PublicKey}
			assert.Error(t, verifier.verifyPayload(payload, signature, tc.alg))
		})
	}
}

// The matching curve must still verify, and each algorithm must still reject a
// signature made over the wrong digest on the right curve.
func TestECDSAVerifyAcceptsMatchingCurve(t *testing.T) {
	testCases := []struct {
		alg   SignatureAlgorithm
		curve elliptic.Curve
	}{
		{ES256, elliptic.P256()},
		{ES384, elliptic.P384()},
		{ES512, elliptic.P521()},
	}

	for _, tc := range testCases {
		t.Run(string(tc.alg), func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			require.NoError(t, err)

			signer := &ecDecrypterSigner{privateKey: key}
			payload := []byte("payload")

			sig, err := signer.signPayload(payload, tc.alg)
			require.NoError(t, err, "signPayload")

			verifier := &ecEncrypterVerifier{publicKey: &key.PublicKey}
			err = verifier.verifyPayload(payload, sig.Signature, tc.alg)
			assert.NoError(t, err, "verifyPayload rejected a matching %s signature", tc.alg)

			err = verifier.verifyPayload([]byte("other"), sig.Signature, tc.alg)
			assert.Error(t, err, "verifyPayload accepted a signature over a different payload")
		})
	}
}

func TestECDSAVerifyRejectsNilKey(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			assert.Failf(t, "unexpected result", "verifyPayload panicked on a nil public key: %v", r)
		}
	}()

	verifier := &ecEncrypterVerifier{publicKey: nil}
	err := verifier.verifyPayload([]byte("payload"), make([]byte, 64), ES256)
	assert.Error(t, err, "verifyPayload accepted a nil public key, want an error")
}

// RFC 7518 Sections 3.3, 3.5, 4.2 and 4.3 each require a modulus of at least
// 2048 bits.
func TestRSARejectsUndersizedKeys(t *testing.T) {
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)

	signer := &rsaDecrypterSigner{privateKey: small}
	verifier := &rsaEncrypterVerifier{publicKey: &small.PublicKey}

	for _, alg := range []SignatureAlgorithm{RS256, RS384, RS512, PS256, PS384, PS512} {
		_, err = signer.signPayload([]byte("payload"), alg)
		assert.Same(t, ErrInvalidKeySize, err, "signPayload(%s) with a 1024 bit key: got %v, want %v", alg, err, ErrInvalidKeySize)

		err = verifier.verifyPayload([]byte("payload"), make([]byte, 128), alg)
		assert.Same(t, ErrInvalidKeySize, err, "verifyPayload(%s) with a 1024 bit key: got %v, want %v", alg, err, ErrInvalidKeySize)
	}

	for _, alg := range []KeyAlgorithm{RSA1_5, RSA_OAEP, RSA_OAEP_256, RSA_OAEP_384, RSA_OAEP_512} {
		_, err = verifier.encrypt(make([]byte, 32), alg)
		assert.Same(t, ErrInvalidKeySize, err, "encrypt(%s) with a 1024 bit key: got %v, want %v", alg, err, ErrInvalidKeySize)

		_, err = signer.decrypt(make([]byte, 128), alg, randomKeyGenerator{size: 32})
		assert.Same(t, ErrInvalidKeySize, err, "decrypt(%s) with a 1024 bit key: got %v, want %v", alg, err, ErrInvalidKeySize)
	}
}

func TestRSAAcceptsMinimumKeySize(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, minRSAKeyBits)
	require.NoError(t, err)

	signer := &rsaDecrypterSigner{privateKey: key}
	verifier := &rsaEncrypterVerifier{publicKey: &key.PublicKey}

	for _, alg := range []SignatureAlgorithm{RS256, PS512} {
		sig, err := signer.signPayload([]byte("payload"), alg)
		require.NoError(t, err, "signPayload(%s) with a %d bit key", alg, minRSAKeyBits)

		err = verifier.verifyPayload([]byte("payload"), sig.Signature, alg)
		assert.NoError(t, err, "verifyPayload(%s) rejected a conforming key", alg)
	}

	// RFC 8017 Section 7.1.1 limits an OAEP message to k - 2hLen - 2 octets, which for SHA-512 is 126 at the minimum
	// modulus, so the 64 octet key of A256CBC-HS512, the largest there is, always fits.
	cek := make([]byte, getContentCipher(A256CBC_HS512).keySize())
	require.Len(t, cek, 64)

	for _, alg := range []KeyAlgorithm{RSA1_5, RSA_OAEP, RSA_OAEP_256, RSA_OAEP_384, RSA_OAEP_512} {
		jek, err := verifier.encrypt(cek, alg)
		require.NoError(t, err, "encrypt(%s) with a %d bit key", alg, minRSAKeyBits)

		actual, err := signer.decrypt(jek, alg, randomKeyGenerator{size: len(cek)})
		require.NoError(t, err, "decrypt(%s) with a %d bit key", alg, minRSAKeyBits)
		assert.Equal(t, cek, actual, "decrypt(%s)", alg)
	}
}

// Test vectors from Project Wycheproof, rsa_oaep_2048_sha384_mgf1sha384_test.json and
// rsa_oaep_2048_sha512_mgf1sha512_test.json, with the test case IDs those files give them:
// https://github.com/C2SP/wycheproof/tree/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1
func TestRSAOAEPWycheproofVectors(t *testing.T) {
	type vector struct {
		name       string
		id         int
		ciphertext string
		// expected is empty when the ciphertext is invalid.
		expected string
	}

	testCases := []struct {
		alg     KeyAlgorithm
		key     string
		vectors []vector
	}{
		{
			alg: RSA_OAEP_384,
			key: `
				MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDNpvpcp2v+BJLsV+Cjv/9yctyNHiWtH7M4qgUPAsEE5jEz1rW3
				xJheu66awDalucAwdNYK7I4luvOSoMQw/wW4jpSIBdPddFEdiIUlCntXQhWtoBXFWQdmhuJTzMlsCBWxKR7nh8wzY7T3fZMOuZjX
				xYKyTOqc4h3pcieRmJhjon68gKAN5b0vkih3XlpM6wVNWMm+NqBUM2lxoTZC3ZUQ3WlqomjbOqsimdXYj45WJDTRQnCU09+OctHv
				abTtNNErrDdSI7KiXPIn9zX4FuheFyOTBHaaYIIVTNFYmfwervtpt0ij5e0k04NyWX3j5OKie5UdasfbGC1oCdj/URt/AgMBAAEC
				ggEAWj3JYtr8omyzZA5zvqdDmp8YdLwj4EImzNiee6XDuTihopO3Dbqw+fD1f2aVFEfcM+cw/X4sKhZNR6xQKwfdJM08FCwqeeTO
				q1z6v/RHh1SyWowCwaR9gNnzer5ELKmniyP2Mbb/PhWklW1/GFkM3rIG1eK2mL0ITyYOgu8o/57G28haiV7Io4ZXUPUBuWEl2xu9
				2ZpK5GiK2zBKq9/E4M+5/mtrwNt0yIr4IX7tc4oNBP6NMsHREDcM4cGy9jBlc1BpSUJzCHjm//d62n6aMX34vAWepwgTJTBrjrL6
				DTo9ifrkdtk0SJK81aQs+Dt7zz4OUbTHjnKzIHpgpwGtsQKBgQDviFuH4lwp0e5DHR9Kznh8T4guktEsSydmyE+JJjEG7wvg3cTe
				O/BhorpG/+fBMq5n0zfwTcZtrrneVTeR9JifULIkyYGBK1OI0cK11TNJphOTv2YRmVtpiPFDwnjMwmDP6CpqxKZAmAfqsyZkt+4/
				HEHf5Wfgl/16/oUghxocUwKBgQDbylgiiMgaMNZYHycgUKX+p3PXETAb3W7KxyFOAMD8uUmPHlhQhrFEY8yJoCwud6iSccBYxvaf
				PNE1U5lNinbPYq2eJ1IXcg1i626IjsRQnOpHS1Pze0WPyVbdMd87tux95lnojn5wn+O+ao03Jkw9IOfQiCds52UaQDxo1sR+pQKB
				gQCdfofIUdKNgMXrhPN1SUq5WcXN8aTtPcD7eMuq/tyPlY+227o88SY93DQkyNBGHJ/GDoAiVdEZfyAhCuEN68iKQBHR1Fh9aNJ1
				DI685iDh1PvcUqW2/qG3Q153UiABafEj4qA5MXGq2QujiwW8hZ92CYtavsjNSMJXI5C+8XX+lwKBgA7tYC0AQy7cMEKN4xdjwtJX
				xxtNNIo/8L1e5tkoXfMMFn3c3ryhWTq+2G5kbXu+brl7dkfRQ4CvHbpUci39AHK3TflWzFGBUn1sZfZqU9Txw0uSRyJbNe89CmQ9
				dd7VXpxyX5rWyqmVgl81V1/ufvEL4hKcnKjd0lUFFdU8+N1tAoGAEB0fSa+wTQZb2MKQAdIS5ze7ppYQhXSjMKnLrMUb9slllPN/
				upyN4VbCJjcdSZAhkeH2nYShNSGTv/KeMY6zbt5v+6uTtlVez2rdyp4TTCAiCi0ksDptI++MYIpRhnafZv4vayG8OfYnetcGA4uQ
				eHLEcWYJwiN2ITDvA2FkgvI=`,
			vectors: []vector{
				{
					name: "ShouldDecryptKey",
					id:   7,
					ciphertext: `
						c1fb0843b4e3c77e622d1197ee897b8251971172ddd2a1bb94142173451d1748b468a450b15bc062adc94311fbd43a807391
						721bc05a4949b39af2ceafb1bbbe6e157237c6a7cb33fb971cef3c7bb172ca76f27e5a70b4ab501b8c4f695145da34f00a54
						deb47baf1f4722c313a1822b8746109c471f4fd8e6941cefe545804fad30e789e419aa32f16958fa667ed42912d6dfb5cc6d
						7635e2867253bfeb5ae946283f4fbc001fe8f578ca00c735f6cb02f65efaff2401f9da630ac2ed9ca7d44e4de8ae1ff64255
						60d54d75a934937021589418b91573b4eeb4f698383009c3074939d83c90d463a2c799c16e06c6467641d335b001ef89c941
						2f7478d5afb9`,
					expected: `
						e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff`,
				},
				{
					name: "ShouldDecryptLongestMessage",
					id:   11,
					ciphertext: `
						348f6680d25d93e7f8f17f2410dd4bdc8a2ba5c9d29b17f3dc1e308d868ef3e1121982635c60fd386f77566370f5bc0d34e9
						596637c59b00a6eb665bf57071260483f72a5cf0bd6ad806a049aa670ffac206672fad6e206d9e13f82d89cd3675a888873c
						fdd1ea20feec04ac9e1d4daebc58ae9ebb84459a3481d268468f6e97bbad0011247576cdcea319b68b19ce7f2573cb3d711e
						078b9e206fea729e5b61d67f400a335aedb48f673af1a81c2998d80ba34ac18530ccef71838658e8937c127f5d5ce93a525a
						2ec60c98569d785592490fcf3c72d53791f8e81244292f1824264518bb827adf1205e6a2e1ca7d01195dd4c3616acb7580c0
						c9c572024a4f`,
					expected: `
						7878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878
						7878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878
						7878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878
						7878787878787878`,
				},
				{
					name: "ShouldRejectModifiedLabelHash",
					id:   12,
					ciphertext: `
						a642bede4d119d37ba3c6f729ab8ef09055a41c5cc650a954bd0a2aa248172f3e332d3caf27f6652202287705d58b3ec31a5
						925083486c50c31ea5b27a693b2b93c6a4be3c5938a478148ed6600042970d71e2ae81e21a2f60ea683c4a11be85d2a00cd3
						9edb6f05f8e93c2d760e68ba74a42dcecb6a890536c7bb093146a8161e8847b18ddf18e13eb04fcd841260016084b23efad5
						f36c3c5374a850b26f97e8076f9e288c9e904845c46df4fd8af41031dc6a9dc41c35c1ac73fb9586e308ecb8260d85d730ff
						e78bcc0439e4845bc9f6197956b2e4dfa4c5e6367b203c1a450a081e3edf6b50aa85303bbb547efbab5009fa80839d78a7d3
						c8514815a993`,
				},
				{
					name: "ShouldRejectNonZeroFirstByte",
					id:   23,
					ciphertext: `
						c295f57de51d491eff362ae8459c8be0224f27393a6d135bc8656b4f4a801f50e1c4c48b9eb52dda12c397416a89f709813f
						c500804e0cb458ce64d7c2c96f3f1f89ce70eb79b1f3c2efbdc46e1bf5dc8deeec5a34ab252568aaf8b6d832f677c04aac91
						3901cd37c6914fc3517e53de1d75060c6c2d766625b5b8163ba556414cd114f45403f73d2676b7fcf9208d4f299d492f146f
						3e3da32ebfbde77a4f91574abe2195af5ba3b91bc4fe441e15e01da0fcd6d9e374aac38e622697b9385edb493bba4a486d35
						e8700c5009ec9cb82cac71a88c854edc6f1ceef96e759c64b08350f8073fff929468ef5aa83a86bffd9750dc43ea99927e93
						b4b3f84819c8`,
				},
				{
					name: "ShouldRejectUnreducedCiphertext",
					id:   27,
					ciphertext: `
						6749f8fd98c540708bffac94da9c82c0a0b7bcb442df67ecdcf7f7a123553ba9c48a0b839ec9ad7ea87a67eb596aa64b615c
						9f0fe0dda9dac9bca923c0cbb757879a774889804d12869a545cb2e4520ab36ca49c866e143ff9099cf1be236abcad4bf0f2
						f75c84a5603ef2b9bf440088794252abc4b92601be3f59f6539b7f97abcde544a6c6cdcba0dd09310486f994510d733dac52
						05f559dbc7f7f29b21e3b18537d246955765c2ec598d116a167c58cc71190c24a1566272177ab0adc1edb6609eb88508db34
						af09ea1607a8a1920b30e3eef3dad294b8057603327063e1b2bf59b75177639c17150c2704d03ab4d7f2f475a6ae0c0c6bc8
						5881787d86db00`,
				},
				{
					name: "ShouldRejectTruncatedCiphertext",
					id:   31,
					ciphertext: `
						7bcf450f416e428980a488bc8307674976253008d81340a2f519a1f4b936abf02028c2e7614f4aa31a8b3e17c96b4922340a
						6a9696fd4ff358c1a84c347b405033459f9192e9f7d611ca2da6a669a895d491a3c1908cb598730b596d66b1d4b7617f3376
						6af385c333f037e7341c9680f9854f6ab4f2c986462d874f4dc66c6fa4f49fd3ef33d7c8cd81d7608411aa610e5e9101dbdb
						a522f75cd12c575b42d082811227ba10319f6ea0c9a2eb6a3e63cfe0c1bab18f29091fc5d6372785208a830f732f8a0635f5
						ee7b0b9d2d62ff9f1a6cb88da253ad5f0d56e572548a350a7e12ff846d09ad5352fa45de484386b529e6f14a1e8055145394
						f8d4f91b80`,
				},
			},
		},
		{
			alg: RSA_OAEP_512,
			key: `
				MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDCxKhgI208kJagdta6UQfg972B4bqRb3N1ckvSsLC2OVaBNxWj
				RXqwRYtx+zWkWyf573rD5XnepF37/QeBnta3AhqlM2xYRCqt2Wyp7p0yRz6dknhWK00QJYreapj7HHz9w7NxbvXexYz3OzWfOJWZ
				tLWGWphjUZ6wAcMkOH2nVUUNs0Ewk2DjgHwFZbjixE+9Xm6NBNAG1+52i46ENggqkPoOg38y9GCHq0oNm+KKp9oXlM6wFyp/UO0g
				9t9kHvvL/SqsiXdcdhpzEAk8ZxyXf6GLDW4B+yX3pDK0LGU1l4TGiSBXGcHPbjpl2uLaQ0wybd6Bu2//+9v23lwWu6dJAgMBAAEC
				ggEAClwnkKWRw+z09igcF+EDiEXlQKlfISlKfO7NdbGMVMUMAueJMRwbAJFSb4erPMjUgYjpgM4OA3e+wA6ffZeTWDy2ah8oHjHS
				C1lLXGai2e/MNtl5qSu4d6lnj5kf9gt34o+sVdZPIcBkVSpDGesKmhhwp2rePDo1NKuDU8PleycINjhZrTpjN/wV/7kJgNk3Q/ly
				10PD3G/dtEJ5B5qAmr7IETpvmH9xdIwDak2vNTsnqB5pg9VqLWW3G5MSjVVpSZ0QrROW8JTu13wETjzp74LwAUwlumk5KMALUEO2
				QbAW41abS9hNaDNyU4ZxMHMhwl5ZDxS+8kHm2O3yT/OYWQKBgQDnShJHWaF03jMYWZaztDfCTtJIID1nSoe8wudqZnvj9UrBXo8E
				5MXlQPThn0AqcdN9OXVtzvv677OACVts+99NeN0gzwhaHxJ2EOO3ECymveGCWUGrYC6bcsCORTOsUDFxOOEL9+3+ow9S7pHqZijC
				zGXna6/ALrnSGrZq03TvJwKBgQDXk7T1UUkhv7xHoeRfqgQ+6gPwUrzmAOxPXGKwFKfEWus/S8AhYOexLe4TXkSyJ6MYVMqDOscG
				0UZwq1kyomnJtvkYisuT5pi0p9/2W7nJY8LgKyzqPy1cslTge2FnkoluN1UMs4FxxMMuCmVDu+as1OmavquhNAqWEBdBK1e8DwKB
				gE3UAgSaZ5cw8haehvSfjyfGaEI2/xKT5Msi9sY6CDR0JRyemhe2d9UmH4EQmoHt3ZHE1PwHa4lMQaWzAF3S/5hNNHPG1vOkgwzR
				sB64xZ2yRYEcUdm+OtC6M4tsQ/AW6BxGXIwveJl3+z8X4mfyyoKKTzwpY3GTB5povLuDvlR/AoGAdno1L8XWvXeU0IGG85SK9NDE
				DWZLbtT/CrapfkA728xkEctd8npBm7y0ZWyfsJHcLtka23iIPZTyc6WYRh3Aqh2nVPei3swTDOZeThUnTClJxs2zx6GlGpbf0ue8
				JqIAadR7J5nYAGC1LC6GbO1t33q8UFGOHfBuCP8a6LQbab0CgYBUed2jD8BrY8tfd+ILsp237sems3pQB/llGkb/tmyQFgvlcAFF
				xqCNlzepjF97oNzvOTUsxdhhLZT9Ajg7jgkxFTdrFU+hzr35Fd3AUacBfWeiOPtDdnSc7ZRxKxF6HQyjHNZToZVd1Uc0bQOyHrCt
				PBI/uF6SyK9QqYXbEOunmw==`,
			vectors: []vector{
				{
					name: "ShouldDecryptKey",
					id:   7,
					ciphertext: `
						a5053d46939bd6c90f2a67f6613070ba40a831428884fbbb09d4923b978f17bf538a5963a0416875300f1b51d56880ecefbe
						58ff6ec7b3740a649f36db16ba6cab9b0e4e7a1ec658fa0fec781361a547a718ef5d9f7d03892bc1b18602436fbe5ff5cc6c
						3cfe8f2e9df960ed89800da546630251d292b00a60d102211db28ad184919709d8d4a1ab89d65ab2fdbcb66e1492c4525417
						eed89a0be2c67a79c5f89494ee7ef9d3d0d7db2de34ec6be5863993e8f64e4601b7945b2ea271efc941c4253b09dd3a3fdec
						6b45038887018a5018771fe60eb67a68bf977e9d3c6b032fa28868df58386902065ba3ac7f028600c5dd5c180552a25d741d
						b12763dc3b89`,
					expected: `
						e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff`,
				},
				{
					name: "ShouldDecryptLongestMessage",
					id:   11,
					ciphertext: `
						89bc06f1f12c0b688352d31ddbe22de92b3e8ce8e0f7d34e5663cef1b473408c932aade4f06b056a52a48a0b7c80c763ccd3
						155f9f4282aa350e9c494dcd99dc2f4c17d53abbf24a37194db5f987aaa176028b2570c8e74aab356e233e406812a17fac0b
						92d27f503e6dcba5578755ad33a105ccd91204c8ed22e923492ff07d5aa702394b5b8cc417e8e390fc8268cab2468a4285a4
						fc327a83038e59114654df7d4dd32910f0fc2e900177d46aea50a61fb0e2066947fc648ef40e22c2156464fad8bfab19d8dd
						9a4aaa8804024693fd2cd45c233c59ec67be03a8b23fd859003b2d01540214b3c06633ce273a9a992d11befc23ef6be34798
						522c074f4ffd`,
					expected: `
						7878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878
						7878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878
						7878787878787878787878787878787878787878787878787878`,
				},
				{
					name: "ShouldRejectModifiedLabelHash",
					id:   12,
					ciphertext: `
						ae26c94476747f8a7454a80c05405bf35799ca1070341b73208de24e7787af7846de55ab36c2d0feacc1653197d42cfd02aa
						bdd57633a69f7fe09bdc72c8ed28c4b1736ca7b285cc685886a5ec535da9db91965b291c53bf92b1ae159974ee795ad0fdb8
						b422c06aeb78923b27ce67a766f142d10f960448679e5fd1176124593d32b9b7653862147637a76a87332acc5be2a955e4bd
						2de8b63d873ff449715f6f1f7c76e4083151dc6d58a3e3144c694a4ec85523fe71b298dca5f0716619ea3e1182a94c5a9f6e
						602844df92d1d2850fb64bd1f28da347b44e0af2017bad6b61a7190dcfded0df48840d3a7bcad796744c7ba5b214002f930b
						28f958cc5f0e`,
				},
				{
					name: "ShouldRejectNonZeroFirstByte",
					id:   23,
					ciphertext: `
						27f08c9efb8bae2841e67397d0bbb2e852c6d844b0b83eb0d3124ce3159020ac4bc750377f11630cda6956954cc9dd8ac5fe
						586e73c045ec8af96ebbc2bb6c0a3bb70c8d67cac5e972b38b20901339ce118e268a8a59675a6dd3db05f0f9c4890061d040
						a8734fd456176d1f4ef81129c7b3daf2eddb2f4c72251fa52550118496230461b583122df9f112599cee7372629b17040303
						85c988c372e4892007777098d3bb278578e306e5a37b89b7665321635b24564055f9f4ade4e2c7007014db3add8093659c28
						5338ff370ff7e644ced701a7f8c131073f8651994758d0394224cd2271275443c079a3121df825024afec839406cd410f20f
						c829aa542702`,
				},
				{
					name: "ShouldRejectUnreducedCiphertext",
					id:   28,
					ciphertext: `
						1638480705c5205519cf173af80e83c66693c4125c66a8399ac71ce7c4726d6536decff58f347ce668aad035916eb76317e8
						fcc2da76727a474a51d2719cb79b0472053180fc72e4f0dcc2c0eeab79c72609ff838945f772f82cfa86471201766711a2af
						8df1835701a53d312ecfb0a9df5d6ec65e662bd60a31599392a858e8e330b774d8337b3aa0336baf2db94dc4dcd1bb4b52ae
						f3bc56db5835aff3bdd9a5626124a8e1e3fe430d3efcbc65b55e1324c9c3a0cb689a2aaa5c06e51a3d4ba99f410501be71df
						5b289787505f2c1f9861e611cc258e8e248c698ed33de78444bf44e0283fab3d45599f3c4e827a9c37f204fc40e7813f424f
						108de3718a1d00`,
				},
				{
					name: "ShouldRejectTruncatedCiphertext",
					id:   32,
					ciphertext: `
						00f421c1c078b8bee9c4a4f355e1ea834c5bca442e9986792a50e66e68c0b8122cb81bb59e0070ca044c1c5b190f9098dbda
						a977a441a8a4c62897edb9484935007aadb6732c1b2b2171aea3ab1513f225ebe7830fb823ec3f5433bd8f3c3e52775bb45f
						a91aa0ad3b7c1bc647b775e4de8e1b22eb971041267878421cf43a5e2a2675b2c940daa55f12a7c79d87d45e08c5592362f5
						e0d7ea668af99eecd2f60d7fc3791e4f53aed79931bd0ba90f701de836d8c8c9be7f7f4aedcbe5c92383932f762bec65fa29
						8eb644877de26eec995146af551ad77ecfd06a3670721ab4c7577e61c048c5dd01b282cfc0fc963b92c78eabd13fba64195d
						74de4829bb`,
				},
			},
		},
	}

	for _, tc := range testCases {
		key, err := x509.ParsePKCS8PrivateKey(fromBase64Bytes(tc.key))
		require.NoError(t, err)

		decrypter := &rsaDecrypterSigner{privateKey: key.(*rsa.PrivateKey)}

		for _, v := range tc.vectors {
			t.Run(fmt.Sprintf("%s/%s/tcId=%d", tc.alg, v.name, v.id), func(t *testing.T) {
				actual, err := decrypter.decrypt(fromHexBytes(v.ciphertext), tc.alg, randomKeyGenerator{size: 32})

				if v.expected == "" {
					// Every failure is the same error, so none reveals which check the padding failed.
					assert.Same(t, rsa.ErrDecryption, err)
					assert.Nil(t, actual)

					return
				}

				require.NoError(t, err)
				assert.Equal(t, fromHexBytes(v.expected), actual)
			})
		}
	}
}

func TestRSARejectsNilKeys(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			assert.Failf(t, "unexpected result", "panicked on a nil key: %v", r)
		}
	}()

	verifier := &rsaEncrypterVerifier{publicKey: nil}
	err := verifier.verifyPayload([]byte("payload"), make([]byte, 256), RS256)
	assert.Error(t, err, "verifyPayload accepted a nil public key, want an error")

	signer := &rsaDecrypterSigner{privateKey: nil}
	_, err = signer.signPayload([]byte("payload"), RS256)
	assert.Error(t, err, "signPayload accepted a nil private key, want an error")
}

// A low-order Ed25519 public key admits a single signature that verifies for
// every message: verification reduces to [S]B = R + [k]A, and for the identity
// point [k]A is the identity whatever the message hashes to, so R = identity
// with S = 0 satisfies it universally. The fork screens for these keys when
// parsing a JWK, but Verify also accepts a raw ed25519.PublicKey, and that path
// reached crypto/ed25519 unscreened.
func TestEd25519VerifyRejectsLowOrderKey(t *testing.T) {
	publicKey := make(ed25519.PublicKey, ed25519.PublicKeySize)
	publicKey[0] = 0x01 // identity point

	signature := make([]byte, ed25519.SignatureSize)
	signature[0] = 0x01 // R = identity, S = 0

	// Precondition: crypto/ed25519 itself accepts this, for any message.
	require.True(t, ed25519.Verify(publicKey, []byte("first message"), signature), "precondition failed: crypto/ed25519 rejected the forgery")

	verifier := &edEncrypterVerifier{publicKey: publicKey}

	for _, message := range []string{"first message", "a completely different message"} {
		err := verifier.verifyPayload([]byte(message), signature, EdDSA)
		assert.Error(t, err, "verifyPayload accepted a low-order key for %q, want an error", message)
	}
}

// Wrong-length keys panicked inside crypto/ed25519 instead of erroring.
func TestEd25519RejectsMalformedKeys(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			assert.Failf(t, "unexpected result", "panicked on a malformed key: %v", r)
		}
	}()

	for _, publicKey := range []ed25519.PublicKey{nil, make([]byte, 31), make([]byte, 33)} {
		verifier := &edEncrypterVerifier{publicKey: publicKey}
		err := verifier.verifyPayload([]byte("payload"), make([]byte, ed25519.SignatureSize), EdDSA)
		assert.Error(t, err, "verifyPayload accepted a %d byte public key, want an error", len(publicKey))
	}

	for _, privateKey := range []ed25519.PrivateKey{nil, make([]byte, 63), make([]byte, 65)} {
		signer := &edDecrypterSigner{privateKey: privateKey}
		_, err := signer.signPayload([]byte("payload"), EdDSA)
		assert.Error(t, err, "signPayload accepted a %d byte private key, want an error", len(privateKey))
	}
}

// A genuine key must still round-trip, and a signature over another payload
// must still be rejected.
func TestEd25519AcceptsValidKey(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	signer := &edDecrypterSigner{privateKey: private}
	verifier := &edEncrypterVerifier{publicKey: public}

	sig, err := signer.signPayload([]byte("payload"), EdDSA)
	require.NoError(t, err, "signPayload")

	err = verifier.verifyPayload([]byte("payload"), sig.Signature, EdDSA)
	assert.NoError(t, err, "verifyPayload rejected a valid signature")

	err = verifier.verifyPayload([]byte("other"), sig.Signature, EdDSA)
	assert.Error(t, err, "verifyPayload accepted a signature over a different payload")
}

// RFC 9864 Section 2.2 registers "Ed25519" as the fully-specified identifier for
// the parameter set that RFC 8037's polymorphic "EdDSA" leaves unstated, and
// Section 4.1.2 deprecates "EdDSA" in the registry. Both name the same
// operation, so a signature made under one identifier verifies under the other.
func TestEd25519FullySpecifiedAlgorithm(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	signer := &edDecrypterSigner{privateKey: private}
	verifier := &edEncrypterVerifier{publicKey: public}

	algorithms := []SignatureAlgorithm{EdDSA, Ed25519}

	for _, signAlg := range algorithms {
		sig, err := signer.signPayload([]byte("payload"), signAlg)
		require.NoError(t, err, "signPayload(%s)", signAlg)

		for _, verifyAlg := range algorithms {
			err = verifier.verifyPayload([]byte("payload"), sig.Signature, verifyAlg)
			assert.NoError(t, err, "signed under %s, verifying under %s", signAlg, verifyAlg)
		}
	}

	// An unrelated algorithm must still be refused.
	err = verifier.verifyPayload([]byte("payload"), make([]byte, 64), ES256)
	assert.Same(t, ErrUnsupportedAlgorithm, err, "verifyPayload(ES256) = %v, want %v", err, ErrUnsupportedAlgorithm)
}

func TestEd25519AlgorithmReachesTheHeader(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	for _, alg := range []SignatureAlgorithm{EdDSA, Ed25519} {
		signer, err := NewSigner(SigningKey{Algorithm: alg, Key: private}, nil)
		require.NoError(t, err, "NewSigner(%s)", alg)

		obj, err := signer.Sign([]byte("payload"))
		require.NoError(t, err, "Sign(%s)", alg)

		serialized, err := obj.CompactSerialize()
		require.NoError(t, err, "CompactSerialize(%s)", alg)

		parsed, err := ParseSignedCompact(serialized, []SignatureAlgorithm{alg})
		require.NoError(t, err, "ParseSignedCompact(%s)", alg)

		got := parsed.Signatures[0].Header.Algorithm
		assert.Equal(t, string(alg), got, "header alg = %q, want %q", got, alg)

		other := EdDSA
		if alg == EdDSA {
			other = Ed25519
		}

		_, err = ParseSignedCompact(serialized, []SignatureAlgorithm{other})
		assert.Error(t, err, "a %s token was accepted by a parse restricted to %s", alg, other)
	}
}

// RFC 8017 Section 7.2.2 sizes an RSAES-PKCS1-v1_5 ciphertext at the octet length of the modulus. The expected
// length was previously taken as the bit length divided by eight, rounded down, so for a modulus whose bit length is
// not a multiple of eight every genuine RSA1_5 message was rejected as the wrong size.
func TestRSA1_5DecryptsWithModulusNotAMultipleOfEightBits(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2052)
	require.NoError(t, err)

	require.NotEqual(t, 0, key.N.BitLen()%8)

	encrypter, err := NewEncrypter(A128GCM, Recipient{Algorithm: RSA1_5, Key: &key.PublicKey}, nil)
	require.NoError(t, err)

	obj, err := encrypter.Encrypt([]byte("hello world"))
	require.NoError(t, err)

	plaintext, err := obj.Decrypt(key)
	require.NoError(t, err)

	require.Equal(t, "hello world", string(plaintext), "decrypted %q, want %q", plaintext, "hello world")
}

// An ecdsa key without a curve does not match any algorithm, and was already rejected for that. Building the error
// dereferenced the missing curve to describe it, so signing or verifying with such a key panicked instead.
func TestECDSAKeyWithoutCurveReturnsError(t *testing.T) {
	t.Run("ShouldNotPanicWhenSigning", func(t *testing.T) {
		signer, err := NewSigner(SigningKey{Algorithm: ES256, Key: &ecdsa.PrivateKey{}}, nil)
		if err != nil {
			return
		}

		_, err = signer.Sign([]byte("payload"))
		require.Error(t, err, "signed with an ecdsa key without a curve")
	})

	t.Run("ShouldNotPanicWhenVerifying", func(t *testing.T) {
		signer, err := NewSigner(SigningKey{Algorithm: ES256, Key: ecTestKey256}, nil)
		require.NoError(t, err)

		obj, err := signer.Sign([]byte("payload"))
		require.NoError(t, err)

		_, err = obj.Verify(&ecdsa.PublicKey{})
		require.Error(t, err, "verified with an ecdsa key without a curve")
	})

	t.Run("ShouldNotPanicWhenSigningWithTypedNilCurve", func(t *testing.T) {
		signer, err := NewSigner(SigningKey{Algorithm: ES256, Key: &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: (*elliptic.CurveParams)(nil)}}}, nil)
		if err != nil {
			return
		}

		_, err = signer.Sign([]byte("payload"))
		require.Error(t, err, "signed with an ecdsa key with a typed nil curve")
	})

	t.Run("ShouldNotPanicWhenVerifyingWithTypedNilCurve", func(t *testing.T) {
		signer, err := NewSigner(SigningKey{Algorithm: ES256, Key: ecTestKey256}, nil)
		require.NoError(t, err)

		obj, err := signer.Sign([]byte("payload"))
		require.NoError(t, err)

		_, err = obj.Verify(&ecdsa.PublicKey{Curve: (*elliptic.CurveParams)(nil)})
		require.Error(t, err, "verified with an ecdsa key with a typed nil curve")
	})
}

// The curve is named rather than sized in the error, since a different curve of the same size is rejected as well.
func TestECDSACurveMismatchNamesTheCurve(t *testing.T) {
	lookalike := &ecdsa.PublicKey{Curve: elliptic.P256().Params(), X: ecTestKey256.X, Y: ecTestKey256.Y}
	signature := make([]byte, 64)

	err := (ecEncrypterVerifier{publicKey: lookalike}).verifyPayload([]byte("payload"), signature, ES256)
	assert.ErrorContains(t, err, "ES256 requires the P-256 curve", "verifyPayload() error = %v, want it to name the P-256 curve", err)

	_, err = (ecDecrypterSigner{privateKey: ecTestKey256}).signPayload([]byte("payload"), ES384)
	assert.ErrorContains(t, err, "ES384 requires the P-384 curve", "signPayload() error = %v, want it to name the P-384 curve", err)
}

func TestECDSAKeyWithoutCoordinatesIsAnError(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	public := &ecdsa.PublicKey{Curve: elliptic.P256()}
	private := &ecdsa.PrivateKey{PublicKey: *public, D: key.D}

	t.Run("NewEncrypter", func(t *testing.T) {
		_, err := NewEncrypter(A128GCM, Recipient{Algorithm: ECDH_ES, Key: public}, nil)
		assert.Error(t, err)
	})

	t.Run("Verify", func(t *testing.T) {
		signer, err := NewSigner(SigningKey{Algorithm: ES256, Key: key}, nil)
		require.NoError(t, err)

		object, err := signer.Sign([]byte("payload"))
		require.NoError(t, err)

		_, err = object.Verify(public)
		assert.Error(t, err)
	})

	t.Run("Decrypt", func(t *testing.T) {
		encrypter, err := NewEncrypter(A128GCM, Recipient{Algorithm: ECDH_ES, Key: &key.PublicKey}, nil)
		require.NoError(t, err)

		object, err := encrypter.Encrypt([]byte("payload"))
		require.NoError(t, err)

		_, err = object.Decrypt(private)
		assert.Error(t, err)
	})
}
