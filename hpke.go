// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package jose

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hpke"
	"errors"
	"fmt"
)

// hpkeSuite is the HPKE cipher suite of an algorithm.
type hpkeSuite struct {
	kem  hpke.KEM
	kdf  hpke.KDF
	aead hpke.AEAD
	// postQuantum is set for the algorithms of draft-ietf-jose-hpke-pq-pqt-02, which are quantum-resistant and use AKP
	// keys. Those of draft-ietf-jose-hpke-encrypt-22 are not, and use EC and OKP keys.
	postQuantum bool
}

// getHPKESuite returns the cipher suite of an HPKE Key Encryption algorithm, and reports whether this package
// implements it.
func getHPKESuite(alg KeyAlgorithm) (hpkeSuite, bool) {
	switch alg {
	case HPKE_0_KE:
		return hpkeSuite{kem: hpke.DHKEM(ecdh.P256()), kdf: hpke.HKDFSHA256(), aead: hpke.AES128GCM()}, true
	case HPKE_1_KE:
		return hpkeSuite{kem: hpke.DHKEM(ecdh.P384()), kdf: hpke.HKDFSHA384(), aead: hpke.AES256GCM()}, true
	case HPKE_2_KE:
		return hpkeSuite{kem: hpke.DHKEM(ecdh.P521()), kdf: hpke.HKDFSHA512(), aead: hpke.AES256GCM()}, true
	case HPKE_3_KE:
		return hpkeSuite{kem: hpke.DHKEM(ecdh.X25519()), kdf: hpke.HKDFSHA256(), aead: hpke.AES128GCM()}, true
	case HPKE_7_KE:
		return hpkeSuite{kem: hpke.DHKEM(ecdh.P256()), kdf: hpke.HKDFSHA256(), aead: hpke.AES256GCM()}, true
	case HPKE_8_KE:
		return newPostQuantumHPKESuite(hpke.MLKEM768P256()), true
	case HPKE_9_KE:
		return newPostQuantumHPKESuite(hpke.MLKEM768X25519()), true
	case HPKE_10_KE:
		return newPostQuantumHPKESuite(hpke.MLKEM1024P384()), true
	case HPKE_12_KE:
		return newPostQuantumHPKESuite(hpke.MLKEM768()), true
	case HPKE_13_KE:
		return newPostQuantumHPKESuite(hpke.MLKEM1024()), true
	default:
		return hpkeSuite{}, false
	}
}

// newPostQuantumHPKESuite returns the cipher suite of a post-quantum algorithm. Every one of them pairs its KEM with
// SHAKE256 and AES-256-GCM.
func newPostQuantumHPKESuite(kem hpke.KEM) hpkeSuite {
	return hpkeSuite{kem: kem, kdf: hpke.SHAKE256(), aead: hpke.AES256GCM(), postQuantum: true}
}

// isHPKE reports whether alg is one of the HPKE Key Encryption algorithms this package implements.
func isHPKE(alg KeyAlgorithm) bool {
	_, ok := getHPKESuite(alg)

	return ok
}

// isPostQuantumHPKE reports whether alg is one of the post-quantum HPKE Key Encryption algorithms, which are the ones
// using AKP keys.
func isPostQuantumHPKE(alg KeyAlgorithm) bool {
	suite, ok := getHPKESuite(alg)

	return ok && suite.postQuantum
}

// checkHPKEAlg returns the cipher suite of alg, or an error if a key belonging to kem may not be used under it.
func checkHPKEAlg(alg KeyAlgorithm, kem hpke.KEM) (hpkeSuite, error) {
	suite, ok := getHPKESuite(alg)
	if !ok || suite.kem.ID() != kem.ID() {
		return hpkeSuite{}, ErrUnsupportedAlgorithm
	}

	return suite, nil
}

// isQuantumResistant reports whether a CEK encrypted under alg stays confidential against a quantum computer.
func isQuantumResistant(alg KeyAlgorithm) bool {
	switch alg {
	case A128KW, A192KW, A256KW,
		A128GCMKW, A192GCMKW, A256GCMKW,
		PBES2_HS256_A128KW, PBES2_HS384_A192KW, PBES2_HS512_A256KW:
		return true
	default:
		return isPostQuantumHPKE(alg)
	}
}

// checkQuantumResistantRecipients rejects a post-quantum recipient alongside one that is not quantum-resistant.
//
// draft-ietf-jose-hpke-pq-pqt-02 Section 5 requires every recipient to use a quantum-resistant algorithm when any of
// them uses one of the algorithms it defines. They all receive the same CEK, so an adversary who records the message
// only has to break the weakest of them.
func checkQuantumResistantRecipients(recipients []Recipient) error {
	var pq, traditional KeyAlgorithm

	for _, recipient := range recipients {
		switch {
		case isPostQuantumHPKE(recipient.Algorithm):
			pq = recipient.Algorithm
		case !isQuantumResistant(recipient.Algorithm):
			traditional = recipient.Algorithm
		}
	}

	if pq != "" && traditional != "" {
		return fmt.Errorf("go-jose/go-jose: key algorithm '%s' is not quantum-resistant and cannot be combined with '%s'", traditional, pq)
	}

	return nil
}

// hpkeRecipientInfo builds the Recipient_structure of draft-ietf-jose-hpke-encrypt-22 Section 6.1, which is the HPKE
// info parameter and binds the encrypted CEK to the content encryption algorithm. The recipient_extra_info field is
// always empty.
func hpkeRecipientInfo(enc ContentEncryption) []byte {
	return []byte("JOSE-HPKE rcpt\xff" + string(enc) + "\xff")
}

// hpkeKeyEncrypter encrypts a CEK to an HPKE public key.
type hpkeKeyEncrypter struct {
	publicKey  hpke.PublicKey
	contentAlg ContentEncryption
}

// hpkeKeyDecrypter decrypts a CEK with an HPKE private key.
type hpkeKeyDecrypter struct {
	privateKey hpke.PrivateKey
}

// newHPKERecipient creates a recipient for an HPKE public key. The caller has to set contentAlg on the key encrypter
// before it is used.
func newHPKERecipient(alg KeyAlgorithm, publicKey hpke.PublicKey) (recipientKeyInfo, error) {
	if _, err := checkHPKEAlg(alg, publicKey.KEM()); err != nil {
		return recipientKeyInfo{}, err
	}

	return recipientKeyInfo{
		keyAlg:       alg,
		keyEncrypter: &hpkeKeyEncrypter{publicKey: publicKey},
	}, nil
}

// newHPKERecipientFromEC creates a recipient for an EC public key.
func newHPKERecipientFromEC(alg KeyAlgorithm, publicKey *ecdsa.PublicKey) (recipientKeyInfo, error) {
	hpkeKey, err := newHPKEPublicKeyFromEC(publicKey)
	if err != nil {
		return recipientKeyInfo{}, err
	}

	return newHPKERecipient(alg, hpkeKey)
}

// newHPKERecipientFromX25519 creates a recipient for an X25519 public key.
func newHPKERecipientFromX25519(alg KeyAlgorithm, publicKey *ecdh.PublicKey) (recipientKeyInfo, error) {
	hpkeKey, err := newHPKEPublicKeyFromX25519(publicKey)
	if err != nil {
		return recipientKeyInfo{}, err
	}

	return newHPKERecipient(alg, hpkeKey)
}

func newHPKEPublicKeyFromEC(publicKey *ecdsa.PublicKey) (hpke.PublicKey, error) {
	if publicKey == nil || publicKey.Curve == nil || publicKey.X == nil || publicKey.Y == nil {
		return nil, errors.New("invalid public key")
	}

	ecdhKey, err := publicKey.ECDH()
	if err != nil {
		return nil, fmt.Errorf("invalid public key: %w", err)
	}

	hpkeKey, err := hpke.NewDHKEMPublicKey(ecdhKey)
	if err != nil {
		return nil, fmt.Errorf("invalid public key: %w", err)
	}

	return hpkeKey, nil
}

func newHPKEPublicKeyFromX25519(publicKey *ecdh.PublicKey) (hpke.PublicKey, error) {
	if err := validateX25519PublicKey(publicKey); err != nil {
		return nil, err
	}

	hpkeKey, err := hpke.NewDHKEMPublicKey(publicKey)
	if err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid X25519 public key: %w", err)
	}

	return hpkeKey, nil
}

func newHPKEPrivateKeyFromEC(privateKey *ecdsa.PrivateKey) (hpke.PrivateKey, error) {
	if privateKey == nil || privateKey.D == nil || privateKey.X == nil || privateKey.Y == nil {
		return nil, errors.New("go-jose/go-jose: invalid EC private key")
	}

	ecdhKey, err := privateKey.ECDH()
	if err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid EC private key: %w", err)
	}

	hpkeKey, err := hpke.NewDHKEMPrivateKey(ecdhKey)
	if err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid EC private key: %w", err)
	}

	return hpkeKey, nil
}

func newHPKEPrivateKeyFromX25519(privateKey *ecdh.PrivateKey) (hpke.PrivateKey, error) {
	if err := validateX25519PrivateKey(privateKey); err != nil {
		return nil, err
	}

	hpkeKey, err := hpke.NewDHKEMPrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid X25519 private key: %w", err)
	}

	return hpkeKey, nil
}

func (ctx *hpkeKeyEncrypter) encryptKey(cek []byte, alg KeyAlgorithm) (recipientInfo, error) {
	suite, err := checkHPKEAlg(alg, ctx.publicKey.KEM())
	if err != nil {
		return recipientInfo{}, err
	}

	if ctx.contentAlg == "" {
		return recipientInfo{}, errors.New("go-jose/go-jose: missing content encryption algorithm")
	}

	encapsulated, sender, err := hpke.NewSender(ctx.publicKey, suite.kdf, suite.aead, hpkeRecipientInfo(ctx.contentAlg))
	if err != nil {
		return recipientInfo{}, err
	}

	encryptedKey, err := sender.Seal(nil, cek)
	if err != nil {
		return recipientInfo{}, err
	}

	header := &rawHeader{}

	if err = header.set(headerEK, newBuffer(encapsulated)); err != nil {
		return recipientInfo{}, err
	}

	return recipientInfo{
		encryptedKey: encryptedKey,
		header:       header,
	}, nil
}

func (ctx *hpkeKeyDecrypter) decryptKey(headers rawHeader, recipient *recipientInfo, _ keyGenerator) ([]byte, error) {
	if recipient == nil {
		return nil, errors.New("go-jose/go-jose: missing recipient")
	}

	suite, err := checkHPKEAlg(headers.getAlgorithm(), ctx.privateKey.KEM())
	if err != nil {
		return nil, err
	}

	// The presence of "psk_id" selects the HPKE mode, so it cannot be ignored.
	if headers.isSet(headerPSKID) {
		return nil, errors.New("go-jose/go-jose: the HPKE pre-shared key mode is not supported")
	}

	encapsulated, err := headers.getEK()
	if err != nil {
		return nil, errors.New("go-jose/go-jose: invalid ek header")
	}

	if encapsulated == nil {
		return nil, errors.New("go-jose/go-jose: missing ek header")
	}

	receiver, err := hpke.NewRecipient(encapsulated.bytes(), ctx.privateKey, suite.kdf, suite.aead, hpkeRecipientInfo(headers.getEncryption()))
	if err != nil {
		return nil, ErrCryptoFailure
	}

	cek, err := receiver.Open(nil, recipient.encryptedKey)
	if err != nil {
		return nil, ErrCryptoFailure
	}

	return cek, nil
}

// hpkePublicOf returns the public half of an HPKE key, and reports whether key was an HPKE key at all.
func hpkePublicOf(key any) (hpke.PublicKey, bool) {
	switch k := key.(type) {
	case hpke.PublicKey:
		return k, true
	case hpke.PrivateKey:
		return k.PublicKey(), true
	default:
		return nil, false
	}
}

// hpkeJWKPublic returns the public half of the HPKE key of a JWK, having checked it against the JWK's algorithm. The
// second return value reports whether the JWK holds an HPKE key at all.
//
// An HPKE key only identifies its KEM, and the draft gives each KEM both an Integrated Encryption and a Key Encryption
// algorithm. The "alg" which AKP requires therefore has to come from the caller, rather than be derived from the key
// as it is for ML-DSA.
func hpkeJWKPublic(k *JSONWebKey) (hpke.PublicKey, bool, error) {
	pub, ok := hpkePublicOf(k.Key)
	if !ok {
		return nil, false, nil
	}

	if k.Algorithm == "" {
		return nil, true, errors.New("go-jose/go-jose: a JWK holding an HPKE key requires an algorithm")
	}

	suite, err := checkHPKEAlg(KeyAlgorithm(k.Algorithm), pub.KEM())
	if err == nil && !suite.postQuantum {
		// The JWK of these algorithms is an EC or OKP key, which has a crypto/ecdsa or crypto/ecdh key instead.
		err = ErrUnsupportedKeyType
	}

	if err != nil {
		return nil, true, fmt.Errorf("go-jose/go-jose: JWK algorithm %q does not match the HPKE key: %w", k.Algorithm, err)
	}

	return pub, true, nil
}

// hpkeRawJWK converts a JWK holding an HPKE key to its AKP representation.
func hpkeRawJWK(k *JSONWebKey) (*rawJSONWebKey, bool, error) {
	pub, ok, err := hpkeJWKPublic(k)
	if !ok || err != nil {
		return nil, ok, err
	}

	raw := &rawJSONWebKey{
		Kty: ktyAKP,
		Alg: k.Algorithm,
		Pub: newBuffer(pub.Bytes()),
	}

	if priv, ok := k.Key.(hpke.PrivateKey); ok {
		// This fails for a key held in hardware, which has no serialization.
		data, err := priv.Bytes()
		if err != nil {
			return nil, true, fmt.Errorf("go-jose/go-jose: cannot serialize HPKE private key: %w", err)
		}

		raw.Priv = newBuffer(data)
	}

	return raw, true, nil
}

// hpkeParseJWK builds an HPKE key from an AKP JWK whose "alg" is a post-quantum HPKE Key Encryption algorithm.
func hpkeParseJWK(raw *rawJSONWebKey) (any, error) {
	suite, ok := getHPKESuite(KeyAlgorithm(raw.Alg))
	if !ok || !suite.postQuantum {
		return nil, ErrUnsupportedKeyType
	}

	if raw.Pub == nil {
		return nil, errors.New("go-jose/go-jose: invalid AKP key, missing pub value")
	}

	if raw.Priv == nil {
		publicKey, err := suite.kem.NewPublicKey(raw.Pub.bytes())
		if err != nil {
			return nil, fmt.Errorf("go-jose/go-jose: invalid AKP public key: %w", err)
		}

		return publicKey, nil
	}

	privateKey, err := suite.kem.NewPrivateKey(raw.Priv.bytes())
	if err != nil {
		return nil, fmt.Errorf("go-jose/go-jose: invalid AKP private key: %w", err)
	}

	if !bytes.Equal(raw.Pub.bytes(), privateKey.PublicKey().Bytes()) {
		return nil, errors.New("go-jose/go-jose: invalid AKP key, pub does not match the public key derived from priv")
	}

	return privateKey, nil
}

// hpkeThumbprintInput builds the JWK Thumbprint input for a JWK holding an HPKE key. A private key thumbprints as its
// public half.
func hpkeThumbprintInput(k *JSONWebKey) (string, bool, error) {
	pub, ok, err := hpkeJWKPublic(k)
	if !ok || err != nil {
		return "", ok, err
	}

	return akpThumbprintInput(k.Algorithm, pub.Bytes()), true, nil
}
