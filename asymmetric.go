// SPDX-FileCopyrightText: 2014 Square Inc.
// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"crypto"
	"crypto/aes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // G505: RFC 7518 Section 4.3 defines RSA-OAEP with it.
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"math/big"
	"slices"

	josecipher "authelia.com/provider/jose/cipher"
	"authelia.com/provider/jose/internal/json"
)

// A generic RSA-based encrypter/verifier.
type rsaEncrypterVerifier struct {
	publicKey *rsa.PublicKey
	limits    Limits
}

// A generic RSA-based decrypter/signer.
type rsaDecrypterSigner struct {
	privateKey *rsa.PrivateKey
	limits     Limits
}

// A generic EC-based encrypter/verifier.
type ecEncrypterVerifier struct {
	publicKey *ecdsa.PublicKey

	// apuData and apvData carry the ECDH-ES "apu" / "apv" key agreement inputs
	// when this value acts as a JWE key encrypter. They are unused when it acts
	// as a JWS verifier.
	apuData []byte
	apvData []byte
}

type edEncrypterVerifier struct {
	publicKey ed25519.PublicKey
}

// A key generator for ECDH-ES.
type ecKeyGenerator struct {
	size      int
	algID     string
	apuData   []byte
	apvData   []byte
	publicKey *ecdsa.PublicKey
}

// A generic EC-based decrypter/signer.
type ecDecrypterSigner struct {
	privateKey *ecdsa.PrivateKey
}

type edDecrypterSigner struct {
	privateKey ed25519.PrivateKey
}

// checkRSAPublicKey rejects a key which is unusable, or whose modulus is not
// of a permitted size.
func checkRSAPublicKey(publicKey *rsa.PublicKey, limits Limits) error {
	if publicKey == nil || publicKey.N == nil {
		return ErrUnsupportedKeyType
	}

	if !validRSAExponent(publicKey.E) {
		return errInvalidRSAExponent
	}

	return limits.checkRSAModulus(publicKey.N)
}

// checkRSAPrivateKey rejects a key which is unusable, or whose modulus is not
// of a permitted size.
func checkRSAPrivateKey(privateKey *rsa.PrivateKey, limits Limits) error {
	if privateKey == nil {
		return ErrUnsupportedKeyType
	}

	return checkRSAPublicKey(&privateKey.PublicKey, limits)
}

// newRSARecipient creates recipientKeyInfo based on the given key.
func newRSARecipient(keyAlg KeyAlgorithm, publicKey *rsa.PublicKey, limits Limits) (recipientKeyInfo, error) {
	// Verify that key management algorithm is supported by this encrypter.
	switch keyAlg {
	case RSA1_5, RSA_OAEP, RSA_OAEP_256, RSA_OAEP_384, RSA_OAEP_512:
	default:
		return recipientKeyInfo{}, ErrUnsupportedAlgorithm
	}

	if publicKey == nil {
		return recipientKeyInfo{}, errors.New("invalid public key")
	}

	if err := checkRSAPublicKey(publicKey, limits); err != nil {
		return recipientKeyInfo{}, err
	}

	return recipientKeyInfo{
		keyAlg: keyAlg,
		keyEncrypter: &rsaEncrypterVerifier{
			publicKey: publicKey,
			limits:    limits,
		},
	}, nil
}

// newRSASigner creates a recipientSigInfo based on the given key.
func newRSASigner(sigAlg SignatureAlgorithm, privateKey *rsa.PrivateKey, limits Limits) (recipientSigInfo, error) {
	// Verify that key management algorithm is supported by this encrypter.
	switch sigAlg {
	case RS256, RS384, RS512, PS256, PS384, PS512:
	default:
		return recipientSigInfo{}, ErrUnsupportedAlgorithm
	}

	if privateKey == nil {
		return recipientSigInfo{}, errors.New("invalid private key")
	}

	if err := checkRSAPrivateKey(privateKey, limits); err != nil {
		return recipientSigInfo{}, err
	}

	if err := checkRSAPrivateParameters(privateKey, limits); err != nil {
		return recipientSigInfo{}, err
	}

	return recipientSigInfo{
		sigAlg: sigAlg,
		publicKey: staticPublicKey(&JSONWebKey{
			Key: privateKey.Public(),
		}),
		signer: &rsaDecrypterSigner{
			privateKey: privateKey,
			limits:     limits,
		},
	}, nil
}

// isEdDSAAlg reports whether alg names Ed25519 signing.
//
// RFC 9864 Section 2.2 registers "Ed25519" as the fully-specified identifier for
// the parameter set that the polymorphic "EdDSA" of RFC 8037 leaves unstated.
// Both name the same operation, so both are accepted; the caller decides which
// one goes in the header.
func isEdDSAAlg(alg SignatureAlgorithm) bool {
	return alg == EdDSA || alg == Ed25519
}

func newEd25519Signer(sigAlg SignatureAlgorithm, privateKey ed25519.PrivateKey) (recipientSigInfo, error) {
	if !isEdDSAAlg(sigAlg) {
		return recipientSigInfo{}, ErrUnsupportedAlgorithm
	}

	if privateKey == nil {
		return recipientSigInfo{}, errors.New("invalid private key")
	}

	if err := validateEd25519PrivateKey(privateKey); err != nil {
		return recipientSigInfo{}, err
	}

	return recipientSigInfo{
		sigAlg: sigAlg,
		publicKey: staticPublicKey(&JSONWebKey{
			Key: privateKey.Public(),
		}),
		signer: &edDecrypterSigner{
			privateKey: privateKey,
		},
	}, nil
}

// newECDHRecipient creates recipientKeyInfo based on the given key.
func newECDHRecipient(keyAlg KeyAlgorithm, publicKey *ecdsa.PublicKey) (recipientKeyInfo, error) {
	// Verify that key management algorithm is supported by this encrypter.
	switch keyAlg {
	case ECDH_ES, ECDH_ES_A128KW, ECDH_ES_A192KW, ECDH_ES_A256KW:
	default:
		return recipientKeyInfo{}, ErrUnsupportedAlgorithm
	}

	if publicKey == nil || publicKey.X == nil || publicKey.Y == nil {
		return recipientKeyInfo{}, errors.New("invalid public key")
	}

	if _, err := publicKey.ECDH(); err != nil {
		return recipientKeyInfo{}, fmt.Errorf("invalid public key: %w", err)
	}

	return recipientKeyInfo{
		keyAlg: keyAlg,
		keyEncrypter: &ecEncrypterVerifier{
			publicKey: publicKey,
		},
	}, nil
}

// newECDSASigner creates a recipientSigInfo based on the given key.
func newECDSASigner(sigAlg SignatureAlgorithm, privateKey *ecdsa.PrivateKey) (recipientSigInfo, error) {
	// Verify that key management algorithm is supported by this encrypter.
	switch sigAlg {
	case ES256, ES384, ES512:
	default:
		return recipientSigInfo{}, ErrUnsupportedAlgorithm
	}

	if privateKey == nil {
		return recipientSigInfo{}, errors.New("invalid private key")
	}

	if !ecPrivateKeyMatches(privateKey) {
		return recipientSigInfo{}, errors.New("go-jose/go-jose: invalid EC private key, x and y do not match d")
	}

	return recipientSigInfo{
		sigAlg: sigAlg,
		publicKey: staticPublicKey(&JSONWebKey{
			Key: privateKey.Public(),
		}),
		signer: &ecDecrypterSigner{
			privateKey: privateKey,
		},
	}, nil
}

// Encrypt the given payload and update the object.
func (ctx rsaEncrypterVerifier) encryptKey(cek []byte, alg KeyAlgorithm) (recipientInfo, error) {
	encryptedKey, err := ctx.encrypt(cek, alg)
	if err != nil {
		return recipientInfo{}, err
	}

	return recipientInfo{
		encryptedKey: encryptedKey,
		header:       &rawHeader{},
	}, nil
}

// Encrypt the given payload. Based on the key encryption algorithm,
// this will either use RSA-PKCS1v1.5 or RSA-OAEP (with SHA-1, SHA-256, SHA-384 or SHA-512).
//
// RFC 7518 Section 4.3 defines OAEP with SHA-1 and SHA-256. The IANA JOSE registry takes RSA-OAEP-384 and
// RSA-OAEP-512 from the W3C Web Cryptography API, which likewise uses the one hash for both OAEP and MGF1.
func (ctx rsaEncrypterVerifier) encrypt(cek []byte, alg KeyAlgorithm) ([]byte, error) {
	if err := checkRSAPublicKey(ctx.publicKey, ctx.limits); err != nil {
		return nil, err
	}

	switch alg {
	case RSA1_5:
		return rsa.EncryptPKCS1v15(randReader, ctx.publicKey, cek) //nolint:staticcheck // RFC 7518 Section 4.2 defines RSA1_5 with it.
	case RSA_OAEP:
		return rsa.EncryptOAEP(sha1.New(), randReader, ctx.publicKey, cek, []byte{}) //nolint:gosec // G401: see the import.
	case RSA_OAEP_256:
		return rsa.EncryptOAEP(sha256.New(), randReader, ctx.publicKey, cek, []byte{})
	case RSA_OAEP_384:
		return rsa.EncryptOAEP(sha512.New384(), randReader, ctx.publicKey, cek, []byte{})
	case RSA_OAEP_512:
		return rsa.EncryptOAEP(sha512.New(), randReader, ctx.publicKey, cek, []byte{})
	}

	return nil, ErrUnsupportedAlgorithm
}

// Decrypt the given payload and return the content encryption key.
func (ctx rsaDecrypterSigner) decryptKey(headers rawHeader, recipient *recipientInfo, generator keyGenerator) ([]byte, error) {
	return ctx.decrypt(recipient.encryptedKey, headers.getAlgorithm(), generator)
}

// Decrypt the given payload. Based on the key encryption algorithm,
// this will either use RSA-PKCS1v1.5 or RSA-OAEP (with SHA-1, SHA-256, SHA-384 or SHA-512).
//
// RFC 7518 Section 4.3 defines OAEP with SHA-1 and SHA-256. The IANA JOSE registry takes RSA-OAEP-384 and
// RSA-OAEP-512 from the W3C Web Cryptography API, which likewise uses the one hash for both OAEP and MGF1.
func (ctx rsaDecrypterSigner) decrypt(jek []byte, alg KeyAlgorithm, generator keyGenerator) ([]byte, error) {
	if err := checkRSAPrivateKey(ctx.privateKey, ctx.limits); err != nil {
		return nil, err
	}

	// Note: The random reader on decrypt operations is only used for blinding,
	// so stubbing is meanlingless (hence the direct use of rand.Reader).
	switch alg {
	case RSA1_5:
		defer func() {
			// DecryptPKCS1v15SessionKey sometimes panics on an invalid payload
			// because of an index out of bounds error, which we want to ignore.
			// This has been fixed in Go 1.3.1 (released 2014/08/13), the recover()
			// only exists for preventing crashes with unpatched versions.
			// See: https://groups.google.com/forum/#!topic/golang-dev/7ihX6Y6kx9k
			// See: https://code.google.com/p/go/source/detail?r=58ee390ff31602edb66af41ed10901ec95904d33
			_ = recover()
		}()

		// Perform some input validation. The ciphertext is the octet length of the modulus, which rounds up: a
		// modulus whose bit length is not a multiple of eight still takes a whole final octet.
		keyBytes := ctx.privateKey.Size()
		if keyBytes != len(jek) {
			// Input size is incorrect, the encrypted payload should always match
			// the size of the public modulus (e.g. using a 2048 bit key will
			// produce 256 bytes of output). Reject this since it's invalid input.
			return nil, ErrCryptoFailure
		}

		cek, _, err := generator.genKey()
		if err != nil {
			return nil, ErrCryptoFailure
		}

		// When decrypting an RSA-PKCS1v1.5 payload, we must take precautions to
		// prevent chosen-ciphertext attacks as described in RFC 3218, "Preventing
		// the Million Message Attack on Cryptographic Message Syntax". We are
		// therefore deliberately ignoring errors here.
		_ = rsa.DecryptPKCS1v15SessionKey(rand.Reader, ctx.privateKey, jek, cek) //nolint:staticcheck // RFC 7518 Section 4.2 defines RSA1_5 with it.

		return cek, nil
	case RSA_OAEP:
		// Use rand.Reader for RSA blinding.
		return rsa.DecryptOAEP(sha1.New(), rand.Reader, ctx.privateKey, jek, []byte{}) //nolint:gosec // G401: see the import.
	case RSA_OAEP_256:
		// Use rand.Reader for RSA blinding.
		return rsa.DecryptOAEP(sha256.New(), rand.Reader, ctx.privateKey, jek, []byte{})
	case RSA_OAEP_384:
		// Use rand.Reader for RSA blinding.
		return rsa.DecryptOAEP(sha512.New384(), rand.Reader, ctx.privateKey, jek, []byte{})
	case RSA_OAEP_512:
		// Use rand.Reader for RSA blinding.
		return rsa.DecryptOAEP(sha512.New(), rand.Reader, ctx.privateKey, jek, []byte{})
	}

	return nil, ErrUnsupportedAlgorithm
}

// Sign the given payload.
func (ctx rsaDecrypterSigner) signPayload(payload []byte, alg SignatureAlgorithm) (Signature, error) {
	if err := checkRSAPrivateKey(ctx.privateKey, ctx.limits); err != nil {
		return Signature{}, err
	}

	var hash crypto.Hash

	switch alg {
	case RS256, PS256:
		hash = crypto.SHA256
	case RS384, PS384:
		hash = crypto.SHA384
	case RS512, PS512:
		hash = crypto.SHA512
	default:
		return Signature{}, ErrUnsupportedAlgorithm
	}

	hasher := hash.New()

	// According to documentation, Write() on hash never fails.
	_, _ = hasher.Write(payload)
	hashed := hasher.Sum(nil)

	var (
		out []byte
		err error
	)

	switch alg {
	case RS256, RS384, RS512:
		// TODO(https://github.com/go-jose/go-jose/issues/40): As of go1.20, the
		// random parameter is legacy and ignored, and it can be nil.
		// https://cs.opensource.google/go/go/+/refs/tags/go1.20:src/crypto/rsa/pkcs1v15.go;l=263;bpv=0;bpt=1
		out, err = rsa.SignPKCS1v15(randReader, ctx.privateKey, hash, hashed)
	case PS256, PS384, PS512:
		out, err = rsa.SignPSS(randReader, ctx.privateKey, hash, hashed, &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
		})
	}

	if err != nil {
		return Signature{}, err
	}

	return Signature{
		Signature: out,
		protected: &rawHeader{},
	}, nil
}

// Verify the given payload.
func (ctx rsaEncrypterVerifier) verifyPayload(payload []byte, signature []byte, alg SignatureAlgorithm) error {
	if err := checkRSAPublicKey(ctx.publicKey, ctx.limits); err != nil {
		return err
	}

	var hash crypto.Hash

	switch alg {
	case RS256, PS256:
		hash = crypto.SHA256
	case RS384, PS384:
		hash = crypto.SHA384
	case RS512, PS512:
		hash = crypto.SHA512
	default:
		return ErrUnsupportedAlgorithm
	}

	hasher := hash.New()

	// According to documentation, Write() on hash never fails.
	_, _ = hasher.Write(payload)
	hashed := hasher.Sum(nil)

	switch alg {
	case RS256, RS384, RS512:
		return rsa.VerifyPKCS1v15(ctx.publicKey, hash, hashed, signature)
	case PS256, PS384, PS512:
		return rsa.VerifyPSS(ctx.publicKey, hash, hashed, signature, &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
		})
	}

	return ErrUnsupportedAlgorithm
}

// Encrypt the given payload and update the object.
func (ctx ecEncrypterVerifier) encryptKey(cek []byte, alg KeyAlgorithm) (recipientInfo, error) {
	return ecdhESEncryptKey(cek, alg, func(algID string, size int) keyGenerator {
		return ecKeyGenerator{
			size:      size,
			algID:     algID,
			apuData:   ctx.apuData,
			apvData:   ctx.apvData,
			publicKey: ctx.publicKey,
		}
	})
}

func (ctx *ecEncrypterVerifier) setPartyInfo(apuData, apvData []byte) {
	ctx.apuData, ctx.apvData = apuData, apvData
}

// ecdhESEncryptKey encrypts the CEK under a key agreed by the generator which newGenerator returns, for the given
// AlgorithmID and key size.
func ecdhESEncryptKey(cek []byte, alg KeyAlgorithm, newGenerator func(algID string, size int) keyGenerator) (recipientInfo, error) {
	var size int

	switch alg {
	case ECDH_ES:
		// ECDH-ES mode doesn't wrap a key, the shared secret is used directly as the key.
		return recipientInfo{
			header: &rawHeader{},
		}, nil
	case ECDH_ES_A128KW:
		size = 16
	case ECDH_ES_A192KW:
		size = 24
	case ECDH_ES_A256KW:
		size = 32
	default:
		return recipientInfo{}, ErrUnsupportedAlgorithm
	}

	kek, header, err := newGenerator(string(alg), size).genKey()
	if err != nil {
		return recipientInfo{}, err
	}

	block, err := aes.NewCipher(kek)
	if err != nil {
		return recipientInfo{}, err
	}

	jek, err := josecipher.KeyWrap(block, cek)
	if err != nil {
		return recipientInfo{}, err
	}

	return recipientInfo{
		encryptedKey: jek,
		header:       &header,
	}, nil
}

// Get key size for EC key generator.
func (ctx ecKeyGenerator) keySize() int {
	return ctx.size
}

// Get a content encryption key for ECDH-ES.
func (ctx ecKeyGenerator) genKey() ([]byte, rawHeader, error) {
	priv, err := ecdsa.GenerateKey(ctx.publicKey.Curve, randReader)
	if err != nil {
		return nil, rawHeader{}, err
	}

	// RFC 7518 Section 4.6.2 makes apu and apv inputs to the Concat KDF. Passing
	// empty values here while decryptKey reads them back out of the header
	// produced a JWE this package could not decrypt itself.
	out := josecipher.DeriveECDHES(ctx.algID, ctx.apuData, ctx.apvData, priv, ctx.publicKey, ctx.size)

	b, err := json.Marshal(&JSONWebKey{
		Key: &priv.PublicKey,
	})
	if err != nil {
		return nil, nil, err
	}

	headers := rawHeader{
		headerEPK: makeRawMessage(b),
	}

	return out, headers, nil
}

// Decrypt the given payload and return the content encryption key.
func (ctx ecDecrypterSigner) decryptKey(headers rawHeader, recipient *recipientInfo, generator keyGenerator) ([]byte, error) {
	if recipient == nil {
		return nil, errors.New("go-jose/go-jose: missing recipient")
	}

	if ctx.privateKey == nil || ctx.privateKey.D == nil || ctx.privateKey.X == nil || ctx.privateKey.Y == nil {
		return nil, errors.New("go-jose/go-jose: invalid EC private key")
	}

	if _, err := ctx.privateKey.ECDH(); err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid EC private key: %w", err)
	}

	if isHPKE(headers.getAlgorithm()) {
		hpkeKey, err := newHPKEPrivateKeyFromEC(ctx.privateKey)
		if err != nil {
			return nil, err
		}

		return (&hpkeKeyDecrypter{privateKey: hpkeKey}).decryptKey(headers, recipient, generator)
	}

	epk, err := headers.getEPK()
	if err != nil {
		return nil, errors.New("go-jose/go-jose: invalid epk header")
	}

	if epk == nil {
		return nil, errors.New("go-jose/go-jose: missing epk header")
	}

	publicKey, ok := epk.Key.(*ecdsa.PublicKey)
	if publicKey == nil || !ok {
		return nil, errors.New("go-jose/go-jose: invalid epk header")
	}

	if publicKey.Curve != ctx.privateKey.Curve {
		return nil, errors.New("go-jose/go-jose: invalid public key in epk header")
	}

	if _, err = publicKey.ECDH(); err != nil {
		return nil, errors.New("go-jose/go-jose: invalid public key in epk header")
	}

	return ecdhESDecryptKey(headers, recipient, generator, func(algID string, apuData, apvData []byte, size int) ([]byte, error) {
		return josecipher.DeriveECDHES(algID, apuData, apvData, ctx.privateKey, publicKey, size), nil
	})
}

// ecdhESDecryptKey recovers the CEK using the key agreement of deriveKey.
func ecdhESDecryptKey(headers rawHeader, recipient *recipientInfo, generator keyGenerator, deriveKey func(algID string, apuData, apvData []byte, size int) ([]byte, error)) ([]byte, error) {
	apuData, err := headers.getAPU()
	if err != nil {
		return nil, errors.New("go-jose/go-jose: invalid apu header")
	}

	apvData, err := headers.getAPV()
	if err != nil {
		return nil, errors.New("go-jose/go-jose: invalid apv header")
	}

	var keySize int

	algorithm := headers.getAlgorithm()
	switch algorithm {
	case ECDH_ES:
		if len(recipient.encryptedKey) != 0 {
			return nil, errors.New("go-jose/go-jose: invalid encrypted key: must be empty for ECDH-ES")
		}

		return deriveKey(string(headers.getEncryption()), apuData.bytes(), apvData.bytes(), generator.keySize())
	case ECDH_ES_A128KW:
		keySize = 16
	case ECDH_ES_A192KW:
		keySize = 24
	case ECDH_ES_A256KW:
		keySize = 32
	default:
		return nil, ErrUnsupportedAlgorithm
	}

	encryptedKey := recipient.encryptedKey
	if len(encryptedKey) == 0 {
		return nil, errors.New("go-jose/go-jose: missing JWE Encrypted Key")
	}

	key, err := deriveKey(string(algorithm), apuData.bytes(), apvData.bytes(), keySize)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	return josecipher.KeyUnwrap(block, encryptedKey)
}

func (ctx edDecrypterSigner) signPayload(payload []byte, alg SignatureAlgorithm) (Signature, error) {
	if !isEdDSAAlg(alg) {
		return Signature{}, ErrUnsupportedAlgorithm
	}

	if err := validateEd25519PrivateKey(ctx.privateKey); err != nil {
		return Signature{}, err
	}

	sig, err := ctx.privateKey.Sign(randReader, payload, crypto.Hash(0))
	if err != nil {
		return Signature{}, err
	}

	return Signature{
		Signature: sig,
		protected: &rawHeader{},
	}, nil
}

func (ctx edEncrypterVerifier) verifyPayload(payload []byte, signature []byte, alg SignatureAlgorithm) error {
	if !isEdDSAAlg(alg) {
		return ErrUnsupportedAlgorithm
	}

	if err := validateEd25519PublicKey(ctx.publicKey); err != nil {
		return err
	}

	ok := ed25519.Verify(ctx.publicKey, payload, signature)
	if !ok {
		return errors.New("go-jose/go-jose: ed25519 signature failed to verify")
	}

	return nil
}

// ecdsaAlgCurve returns the curve and hash a JWS ECDSA algorithm requires.
//
// RFC 7518 Section 3.4 pairs each algorithm with exactly one curve: ES256 with
// P-256, ES384 with P-384 and ES512 with P-521. Signing and verification share
// this mapping so the pairing cannot be enforced on one side only.
func ecdsaAlgCurve(alg SignatureAlgorithm) (elliptic.Curve, crypto.Hash, bool) {
	switch alg {
	case ES256:
		return elliptic.P256(), crypto.SHA256, true
	case ES384:
		return elliptic.P384(), crypto.SHA384, true
	case ES512:
		return elliptic.P521(), crypto.SHA512, true
	default:
		return nil, 0, false
	}
}

func (ctx ecDecrypterSigner) signPayload(payload []byte, alg SignatureAlgorithm) (Signature, error) {
	curve, hash, ok := ecdsaAlgCurve(alg)
	if !ok {
		return Signature{}, ErrUnsupportedAlgorithm
	}

	if ctx.privateKey.Curve != curve {
		return Signature{}, fmt.Errorf("go-jose/go-jose: %s requires the %s curve", alg, curve.Params().Name)
	}

	hasher := hash.New()

	// According to documentation, Write() on hash never fails.
	_, _ = hasher.Write(payload)
	hashed := hasher.Sum(nil)

	r, s, err := ecdsa.Sign(randReader, ctx.privateKey, hashed)
	if err != nil {
		return Signature{}, err
	}

	keyBytes := curveSize(curve)

	// We serialize the outputs (r and s) into big-endian byte arrays and pad
	// them with zeros on the left to make sure the sizes work out. Both arrays
	// must be keyBytes long, and the output must be 2*keyBytes long.
	rBytes := r.Bytes()
	rBytesPadded := make([]byte, keyBytes)
	copy(rBytesPadded[keyBytes-len(rBytes):], rBytes)

	sBytes := s.Bytes()
	sBytesPadded := make([]byte, keyBytes)
	copy(sBytesPadded[keyBytes-len(sBytes):], sBytes)

	return Signature{
		Signature: slices.Concat(rBytesPadded, sBytesPadded),
		protected: &rawHeader{},
	}, nil
}

// Verify the given payload.
func (ctx ecEncrypterVerifier) verifyPayload(payload []byte, signature []byte, alg SignatureAlgorithm) error {
	curve, hash, ok := ecdsaAlgCurve(alg)
	if !ok {
		return ErrUnsupportedAlgorithm
	}

	if ctx.publicKey == nil || ctx.publicKey.X == nil || ctx.publicKey.Y == nil {
		return ErrUnsupportedKeyType
	}

	// The signature width alone does not pin the curve: an r||s pair produced on
	// a weaker curve can be left-padded to the width a stronger algorithm
	// implies. Check the curve itself so a key can only be used under the
	// algorithm RFC 7518 Section 3.4 pairs it with.
	if ctx.publicKey.Curve != curve {
		return fmt.Errorf("go-jose/go-jose: %s requires the %s curve", alg, curve.Params().Name)
	}

	keySize := curveSize(curve)

	if len(signature) != 2*keySize {
		return fmt.Errorf("go-jose/go-jose: invalid signature size, have %d bytes, wanted %d", len(signature), 2*keySize)
	}

	hasher := hash.New()

	// According to documentation, Write() on hash never fails.
	_, _ = hasher.Write(payload)
	hashed := hasher.Sum(nil)

	r := big.NewInt(0).SetBytes(signature[:keySize])
	s := big.NewInt(0).SetBytes(signature[keySize:])

	match := ecdsa.Verify(ctx.publicKey, hashed, r, s)
	if !match {
		return errors.New("go-jose/go-jose: ecdsa signature failed to verify")
	}

	return nil
}
