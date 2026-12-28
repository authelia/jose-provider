// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hpke"
	"errors"
	"fmt"
)

// getIntegratedHPKESuite returns the cipher suite of an HPKE Integrated Encryption algorithm, and reports whether this
// package implements it.
func getIntegratedHPKESuite(alg KeyAlgorithm) (hpkeSuite, bool) {
	switch alg {
	case HPKE_0:
		return hpkeSuite{kem: hpke.DHKEM(ecdh.P256()), kdf: hpke.HKDFSHA256(), aead: hpke.AES128GCM()}, true
	case HPKE_1:
		return hpkeSuite{kem: hpke.DHKEM(ecdh.P384()), kdf: hpke.HKDFSHA384(), aead: hpke.AES256GCM()}, true
	case HPKE_2:
		return hpkeSuite{kem: hpke.DHKEM(ecdh.P521()), kdf: hpke.HKDFSHA512(), aead: hpke.AES256GCM()}, true
	case HPKE_3:
		return hpkeSuite{kem: hpke.DHKEM(ecdh.X25519()), kdf: hpke.HKDFSHA256(), aead: hpke.AES128GCM()}, true
	case HPKE_4:
		return hpkeSuite{kem: hpke.DHKEM(ecdh.X25519()), kdf: hpke.HKDFSHA256(), aead: hpke.ChaCha20Poly1305()}, true
	case HPKE_7:
		return hpkeSuite{kem: hpke.DHKEM(ecdh.P256()), kdf: hpke.HKDFSHA256(), aead: hpke.AES256GCM()}, true
	default:
		return hpkeSuite{}, false
	}
}

// isIntegratedEncryption reports whether alg encrypts the plaintext itself, so that a JWE using it has neither an "enc"
// header parameter nor a content encryption key.
func isIntegratedEncryption(alg KeyAlgorithm) bool {
	_, ok := getIntegratedHPKESuite(alg)

	return ok
}

// checkContentEncryptionAllowlist rejects an empty list of content encryption algorithms, unless every key algorithm is
// one which has no use for it.
func checkContentEncryptionAllowlist(keyAlgorithms []KeyAlgorithm, contentEncryption []ContentEncryption) error {
	if len(contentEncryption) != 0 {
		return nil
	}

	for _, alg := range keyAlgorithms {
		if !isIntegratedEncryption(alg) {
			return errors.New("go-jose/go-jose: no content encryption algorithms provided")
		}
	}

	return nil
}

// checkIntegratedEncryption checks the rules of draft-ietf-jose-hpke-encrypt-22 Section 5 for a parsed JWE in which a
// recipient uses an Integrated Encryption algorithm. The headers are those of that recipient, merged.
func (obj JSONWebEncryption) checkIntegratedEncryption(headers rawHeader, parsed *rawJSONWebEncryption) error {
	if len(obj.recipients) != 1 {
		return errors.New("integrated encryption requires exactly one recipient")
	}

	// The protected header is authenticated by the encryption, and the others are not.
	if obj.protected == nil || !obj.protected.isSet(headerAlgorithm) {
		return errors.New(`integrated encryption requires a protected "alg" header`)
	}

	for _, name := range []HeaderKey{headerEncryption, headerEK} {
		if headers.isSet(name) {
			return fmt.Errorf("integrated encryption does not allow the %q header", name)
		}
	}

	if len(obj.recipients[0].encryptedKey) == 0 {
		return errors.New("integrated encryption requires a JWE Encrypted Key")
	}

	if len(parsed.Iv.bytes()) != 0 {
		return errors.New("integrated encryption requires an empty JWE Initialization Vector")
	}

	if len(parsed.Tag.bytes()) != 0 {
		return errors.New("integrated encryption requires an empty JWE Authentication Tag")
	}

	return nil
}

// integratedEncrypter is an Encrypter for the Integrated Encryption algorithms.
type integratedEncrypter struct {
	alg            KeyAlgorithm
	suite          hpkeSuite
	publicKey      hpke.PublicKey
	keyID          string
	compressionAlg CompressionAlgorithm
	extraHeaders   map[HeaderKey]any
	limits         Limits
}

func newIntegratedEncrypter(enc ContentEncryption, recipient Recipient, opts *EncrypterOptions) (Encrypter, error) {
	if enc != "" {
		return nil, fmt.Errorf("%w: key algorithm '%s' cannot be used with a content encryption algorithm", ErrUnsupportedAlgorithm, recipient.Algorithm)
	}

	suite, ok := getIntegratedHPKESuite(recipient.Algorithm)
	if !ok {
		return nil, ErrUnsupportedAlgorithm
	}

	if err := checkSuitableJWK(recipient.Key, jwkUseEncryption, string(recipient.Algorithm), "", jweKeyOps(recipient.Algorithm, true)); err != nil {
		return nil, err
	}

	publicKey, keyID, err := newHPKEPublicKey(recipient.Key)
	if err != nil {
		return nil, err
	}

	if publicKey.KEM().ID() != suite.kem.ID() {
		return nil, ErrUnsupportedAlgorithm
	}

	if recipient.KeyID != "" {
		keyID = recipient.KeyID
	}

	encrypter := &integratedEncrypter{alg: recipient.Algorithm, suite: suite, publicKey: publicKey, keyID: keyID}

	if opts != nil {
		encrypter.compressionAlg = opts.Compression
		encrypter.extraHeaders = opts.ExtraHeaders
		encrypter.limits = opts.Limits

		if err = encrypter.checkExtraHeaders(); err != nil {
			return nil, err
		}
	}

	return encrypter, nil
}

// checkExtraHeaders rejects the extra headers which this encrypter determines itself or cannot honour. "ek" is not allowed,
// and "psk_id" would claim a mode which is not implemented.
func (ctx *integratedEncrypter) checkExtraHeaders() error {
	return checkExtraHeaders(ctx.extraHeaders, headerAlgorithm, headerEncryption, headerCompression, headerCritical, headerEK, headerPSKID)
}

func (ctx *integratedEncrypter) Encrypt(plaintext []byte) (*JSONWebEncryption, error) {
	return ctx.EncryptWithAuthData(plaintext, nil)
}

func (ctx *integratedEncrypter) EncryptWithAuthData(plaintext, aad []byte) (*JSONWebEncryption, error) {
	// The caller may have changed the extra headers since the encrypter was created.
	if err := ctx.checkExtraHeaders(); err != nil {
		return nil, err
	}

	obj := &JSONWebEncryption{
		protected:  &rawHeader{},
		recipients: make([]recipientInfo, 1),
		limits:     ctx.limits,
	}

	// RFC 7516 Section 5.1 treats an empty JWE AAD value as an absent one.
	if len(aad) != 0 {
		obj.aad = aad
	}

	if err := obj.protected.set(headerAlgorithm, ctx.alg); err != nil {
		return nil, err
	}

	if ctx.keyID != "" {
		if err := obj.protected.set(headerKeyID, ctx.keyID); err != nil {
			return nil, err
		}
	}

	plaintext, err := obj.completeProtected(ctx.compressionAlg, ctx.extraHeaders, plaintext)
	if err != nil {
		return nil, err
	}

	authData, err := obj.computeAuthData()
	if err != nil {
		return nil, err
	}

	encapsulated, sender, err := hpke.NewSender(ctx.publicKey, ctx.suite.kdf, ctx.suite.aead, nil)
	if err != nil {
		return nil, err
	}

	if obj.ciphertext, err = sender.Seal(authData, plaintext); err != nil {
		return nil, err
	}

	obj.recipients[0].encryptedKey = encapsulated

	return obj, nil
}

func (ctx *integratedEncrypter) Options() EncrypterOptions {
	return EncrypterOptions{
		Compression:  ctx.compressionAlg,
		ExtraHeaders: ctx.extraHeaders,
		Limits:       ctx.limits,
	}
}

// decryptIntegrated decrypts a JWE which uses an Integrated Encryption algorithm, with the first of the keys that can.
func (obj JSONWebEncryption) decryptIntegrated(headers rawHeader, keys []any) ([]byte, error) {
	suite, ok := getIntegratedHPKESuite(headers.getAlgorithm())
	if !ok || len(obj.recipients) != 1 {
		return nil, ErrUnsupportedAlgorithm
	}

	// The presence of "psk_id" selects the HPKE mode, so it cannot be ignored.
	if headers.isSet(headerPSKID) {
		return nil, errors.New("go-jose/go-jose: the HPKE pre-shared key mode is not supported")
	}

	authData, err := obj.computeAuthData()
	if err != nil {
		return nil, err
	}

	var (
		usable bool
		errKey error
	)

	// As in Decrypt, each candidate is tried and which of them failed is not reported.
	for _, key := range keys {
		privateKey, err := newHPKEPrivateKey(key)
		if err != nil {
			if errKey == nil {
				errKey = err
			}

			continue
		}

		usable = true

		if privateKey.KEM().ID() != suite.kem.ID() {
			continue
		}

		receiver, err := hpke.NewRecipient(obj.recipients[0].encryptedKey, privateKey, suite.kdf, suite.aead, nil)
		if err != nil {
			continue
		}

		if plaintext, err := receiver.Open(authData, obj.ciphertext); err == nil {
			return obj.decompress(plaintext)
		}
	}

	// No candidate was a key this package can decrypt with, which is a caller error worth reporting as itself.
	if !usable && errKey != nil {
		return nil, errKey
	}

	return nil, ErrCryptoFailure
}

// newHPKEPublicKey returns the HPKE form of a recipient's key, and its key ID if it is a JWK.
func newHPKEPublicKey(key any) (publicKey hpke.PublicKey, keyID string, err error) {
	switch key := key.(type) {
	case *ecdsa.PublicKey:
		publicKey, err = newHPKEPublicKeyFromEC(key)
	case *ecdh.PublicKey:
		publicKey, err = newHPKEPublicKeyFromX25519(key)
	case hpke.PublicKey:
		publicKey = key
	case JSONWebKey:
		publicKey, _, err = newHPKEPublicKey(key.Key)
		keyID = key.KeyID
	case *JSONWebKey:
		if key == nil {
			return nil, "", ErrUnsupportedKeyType
		}

		return newHPKEPublicKey(*key)
	default:
		err = ErrUnsupportedKeyType
	}

	return publicKey, keyID, err
}

// newHPKEPrivateKey returns the HPKE form of a decryption key.
func newHPKEPrivateKey(key any) (hpke.PrivateKey, error) {
	switch key := key.(type) {
	case *ecdsa.PrivateKey:
		return newHPKEPrivateKeyFromEC(key)
	case *ecdh.PrivateKey:
		return newHPKEPrivateKeyFromX25519(key)
	case hpke.PrivateKey:
		return key, nil
	case JSONWebKey:
		return newHPKEPrivateKey(key.Key)
	case *JSONWebKey:
		if key == nil {
			return nil, ErrUnsupportedKeyType
		}

		return newHPKEPrivateKey(key.Key)
	default:
		return nil, ErrUnsupportedKeyType
	}
}
